// The invariant checker has to accept cdxgen's own stateful hash-based
// output (issue 4949): an HSS-LMS, XMSS or XMSSMT detection refines the
// scheme row with the parameter set the signature names. NIST IR 8547
// Table 3 gives each set a category by its hash function, so a refined
// component carries the level of its set, and a component that names no
// set carries none (issue 5043).

import { assert, describe, it } from "poku";

import { canonicalAlgorithm } from "../inventory/cryptoIdentity.js";
import { checkCbomInvariants } from "./cbomInvariants.js";

const statefulComponent = (oid, name) => {
  const identity = canonicalAlgorithm({ oid, name });
  assert.ok(identity, "the identity resolves");
  return {
    type: "cryptographic-asset",
    name: identity.name,
    "bom-ref": identity.bomRef,
    cryptoProperties: {
      assetType: "algorithm",
      oid: identity.oid,
      algorithmProperties: {
        ...(identity.algorithmFamily
          ? { algorithmFamily: identity.algorithmFamily }
          : {}),
        ...(identity.parameterSetIdentifier
          ? { parameterSetIdentifier: identity.parameterSetIdentifier }
          : {}),
        ...(identity.primitive ? { primitive: identity.primitive } : {}),
        ...(identity.nistQuantumSecurityLevel !== undefined
          ? { nistQuantumSecurityLevel: identity.nistQuantumSecurityLevel }
          : {}),
      },
    },
    properties: [],
  };
};

describe("cbom invariants for the stateful hash-based schemes (#4949)", () => {
  it("accepts a refined HSS-LMS identity with the level of its set", () => {
    const components = [
      statefulComponent("1.2.840.113549.1.9.16.3.17", "LMS_SHA256_M32_H10"),
    ];
    assert.strictEqual(
      components[0].cryptoProperties.algorithmProperties
        .nistQuantumSecurityLevel,
      5,
    );
    const violations = checkCbomInvariants({ components }, "stateful");
    assert.deepStrictEqual(violations, []);
  });

  it("accepts a bare scheme row and an LM-OTS set name", () => {
    for (const [oid, name] of [
      ["1.2.840.113549.1.9.16.3.17", undefined],
      ["1.2.840.113549.1.9.16.3.17", "LMOTS_SHA256_N32_W8"],
      ["1.3.6.1.5.5.7.6.34", "XMSS-SHA2_10_256"],
      ["1.3.6.1.5.5.7.6.35", "XMSSMT-SHAKE256_20/2_192"],
    ]) {
      const components = [statefulComponent(oid, name)];
      const violations = checkCbomInvariants({ components }, "stateful");
      assert.deepStrictEqual(violations, [], `${name ?? oid}`);
    }
  });

  it("still rejects a set name the scheme row does not list", () => {
    // The RFC 8391 sets SP 800-208 does not approve stay invalid: a
    // producer that states such a set on an XMSS component is flagged.
    const components = [
      {
        type: "cryptographic-asset",
        name: "XMSS",
        "bom-ref":
          "crypto/algorithm/XMSS@1.3.6.1.5.5.7.6.34-XMSS-SHA512_10_512",
        cryptoProperties: {
          assetType: "algorithm",
          oid: "1.3.6.1.5.5.7.6.34",
          algorithmProperties: {
            algorithmFamily: "XMSS",
            parameterSetIdentifier: "XMSS-SHA512_10_512",
            primitive: "signature",
          },
        },
        properties: [],
      },
    ];
    const violations = checkCbomInvariants({ components }, "stateful");
    assert.strictEqual(violations.length, 1);
    assert.match(violations[0], /parameter set/);
  });

  // A component with the identity of `name` under the scheme OID, whose
  // level is replaced by `level` (left out when undefined).
  const levelled = (oid, name, level) => {
    const component = statefulComponent(oid, name);
    const algorithmProperties = component.cryptoProperties.algorithmProperties;
    delete algorithmProperties.nistQuantumSecurityLevel;
    if (level !== undefined) {
      algorithmProperties.nistQuantumSecurityLevel = level;
    }
    return component;
  };

  it("rejects a level on a stateful scheme that names no set", () => {
    const components = [levelled("1.2.840.113549.1.9.16.3.17", undefined, 5)];
    const violations = checkCbomInvariants({ components }, "stateful");
    assert.strictEqual(violations.length, 1);
    assert.match(violations[0], /NIST category/);
  });

  it("rejects a refined set whose level is not the one of its set", () => {
    // LMS_SHA256_M32_H10 uses SHA-256 (category 5) and
    // XMSS-SHA2_10_192 uses SHA-256/192 (category 3).
    for (const [oid, name, level, expected] of [
      ["1.2.840.113549.1.9.16.3.17", "LMS_SHA256_M32_H10", 3, 5],
      ["1.3.6.1.5.5.7.6.34", "XMSS-SHA2_10_192", 5, 3],
      ["1.3.6.1.5.5.7.6.35", "XMSSMT-SHAKE256_20/2_192", undefined, 3],
    ]) {
      const violations = checkCbomInvariants(
        { components: [levelled(oid, name, level)] },
        "stateful",
      );
      assert.strictEqual(violations.length, 1, name);
      assert.match(
        violations[0],
        new RegExp(`level is ${level}, the table says ${expected}`),
        name,
      );
    }
  });
});
