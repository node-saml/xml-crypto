import { SignedXml, type ErrorFirstCallback } from "../src/index";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as ts from "typescript";
import { expect } from "chai";

describe("Callback invocation", function () {
  const xml = `<x xmlns:wsu='http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd' Id='_1'></x>`;

  function createSigner(privateKey: Buffer): SignedXml {
    const sig = new SignedXml();
    sig.privateKey = privateKey;
    sig.addReference({
      xpath: "//*[local-name(.)='x']",
      digestAlgorithm: "http://www.w3.org/2000/09/xmldsig#sha1",
      transforms: ["http://www.w3.org/2001/10/xml-exc-c14n#"],
    });
    sig.canonicalizationAlgorithm = "http://www.w3.org/2001/10/xml-exc-c14n#";
    sig.signatureAlgorithm = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
    return sig;
  }

  it("invokes the callback once when the callback throws", function () {
    const sig = createSigner(fs.readFileSync("./test/static/client.pem"));

    const errorsSeen: (string | null)[] = [];
    /* eslint-disable-next-line deprecation/deprecation */
    const callback: ErrorFirstCallback<SignedXml> = (err) => {
      errorsSeen.push(err ? err.message : null);
      throw new Error("Error Thrown");
    };

    /* eslint-disable-next-line deprecation/deprecation */
    expect(() => sig.computeSignature(xml, callback)).to.throw("Error Thrown");
    expect(errorsSeen).to.deep.equal([null]);
  });

  it("invokes the callback once, with an error, when signing fails", function () {
    const sig = createSigner(fs.readFileSync("./test/static/client_public.pem"));

    const outcomes: string[] = [];
    /* eslint-disable-next-line deprecation/deprecation */
    sig.computeSignature(xml, (err) => outcomes.push(err ? "error" : "success"));

    expect(outcomes).to.deep.equal(["error"]);
    expect(sig.getSignedXml()).to.equal("");
  });
});

describe("Published TypeScript declarations", function () {
  this.timeout(15000);

  it("type-checks emitted declarations when consumer tsconfig omits the dom lib", function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "xml-crypto-dts-"));
    try {
      const configPath = path.resolve(__dirname, "../tsconfig.json");
      const configFile = ts.readConfigFile(configPath, ts.sys.readFile);
      const parsed = ts.parseJsonConfigFileContent(
        configFile.config,
        ts.sys,
        path.dirname(configPath),
      );
      const emitProgram = ts.createProgram(parsed.fileNames, {
        ...parsed.options,
        outDir: tmpDir,
        declaration: true,
        emitDeclarationOnly: true,
        sourceMap: false,
      });
      const emitResult = emitProgram.emit();
      expect(emitResult.emitSkipped).to.equal(false);

      const consumerEntry = path.join(tmpDir, "consumer.ts");
      fs.writeFileSync(
        consumerEntry,
        [
          'import { SignedXml, C14nCanonicalization, ExclusiveCanonicalization } from "./index";',
          'import { EnvelopedSignature } from "./enveloped-signature";',
          "export const signer = new SignedXml();",
          "export const c14n = new C14nCanonicalization();",
          "export const exc = new ExclusiveCanonicalization();",
          "export const env = new EnvelopedSignature();",
        ].join("\n"),
      );

      const checkProgram = ts.createProgram([consumerEntry], {
        lib: ["lib.es2020.d.ts"],
        types: ["node"],
        module: ts.ModuleKind.CommonJS,
        target: ts.ScriptTarget.ES2020,
        strict: true,
        skipLibCheck: false,
        noEmit: true,
      });
      const diagnostics = ts.getPreEmitDiagnostics(checkProgram).map((d) => {
        const rel = d.file ? path.relative(tmpDir, d.file.fileName) : "<global>";
        return `${rel}: TS${d.code} ${ts.flattenDiagnosticMessageText(d.messageText, " ")}`;
      });

      expect(diagnostics).to.deep.equal([]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
