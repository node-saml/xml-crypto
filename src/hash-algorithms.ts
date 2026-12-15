import * as crypto from "crypto";
import type { HashAlgorithm, HashAlgorithmType } from "./types";
import { XMLDSIG_URIS } from "./xmldsig-uris";

export class Sha1 implements HashAlgorithm {
  getHash = function (xml) {
    const shasum = crypto.createHash("sha1");
    shasum.update(xml, "utf8");
    const res = shasum.digest("base64");
    return res;
  };

  getAlgorithmName = function (): HashAlgorithmType {
    return XMLDSIG_URIS.HASH_ALGORITHMS.SHA1;
  };
}

export class Sha256 implements HashAlgorithm {
  getHash = function (xml) {
    const shasum = crypto.createHash("sha256");
    shasum.update(xml, "utf8");
    const res = shasum.digest("base64");
    return res;
  };

  getAlgorithmName = function (): HashAlgorithmType {
    return XMLDSIG_URIS.HASH_ALGORITHMS.SHA256;
  };
}

export class Sha512 implements HashAlgorithm {
  getHash = function (xml) {
    const shasum = crypto.createHash("sha512");
    shasum.update(xml, "utf8");
    const res = shasum.digest("base64");
    return res;
  };

  getAlgorithmName = function (): HashAlgorithmType {
    return XMLDSIG_URIS.HASH_ALGORITHMS.SHA512;
  };
}
