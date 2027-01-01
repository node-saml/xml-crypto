import type { IdAttribute, NamespaceSpec, SignedXmlOptions } from "./types";
import { declaredPrefix, findNamespaceBindings, xmlnsNamespace } from "./utils";

const xmlNamespace = "http://www.w3.org/XML/1998/namespace";

// https://www.w3.org/TR/xml-names/#NT-NCName
const bmpNameStartChar =
  "A-Z_a-z\\u00C0-\\u00D6\\u00D8-\\u00F6\\u00F8-\\u02FF\\u0370-\\u037D\\u037F-\\u1FFF\\u200C-\\u200D" +
  "\\u2070-\\u218F\\u2C00-\\u2FEF\\u3001-\\uD7FF\\uF900-\\uFDCF\\uFDF0-\\uFFFD";
const ncNameOf = (nameStartChar: string) =>
  `[${nameStartChar}][\\u0300-\\u036F${nameStartChar}\\-.0-9\\u00B7\\u203F\\u2040]*`;
const ncName = ncNameOf(`${bmpNameStartChar}\\u{10000}-\\u{EFFFF}`);
const ncNamePattern = new RegExp(`^${ncName}$`, "u");
// @xmldom/xmldom 0.8 reads no name beyond U+FFFF, so it could not parse such an attribute back.
const parsableNcNamePattern = new RegExp(`^${ncNameOf(bmpNameStartChar)}$`, "u");
const xmlSpace = "[ \\t\\r\\n]";
const percentOrWhitespacePattern = new RegExp(`%|${xmlSpace}`);
// https://www.w3.org/TR/xptr-framework/#NT-SchemeBased
const schemeFragmentPattern = new RegExp(
  `^${xmlSpace}*${ncName}(?::${ncName})?\\(.*\\)${xmlSpace}*$`,
  "su",
);

type IdAttributeOptions = Pick<SignedXmlOptions, "idAttributes" | "idAttribute" | "idMode">;

function frozenEntry(localName: string, namespace: NamespaceSpec): Readonly<IdAttribute> {
  return Object.freeze({
    localName,
    namespace: typeof namespace === "string" ? namespace : Object.freeze(namespace),
  });
}

/**
 * The ID attributes of WS-Security: `wsu:Id`, which is the one added to an element that has
 * neither, and the unqualified `Id` that XML Signature and XML Encryption elements carry.
 * `idMode: "wssecurity"` is shorthand for `idAttributes: WS_SECURITY_ID_ATTRIBUTES`.
 */
export const WS_SECURITY_ID_ATTRIBUTES: ReadonlyArray<Readonly<IdAttribute>> = Object.freeze([
  frozenEntry("Id", {
    uri: "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd",
    prefix: "wsu",
  }),
  frozenEntry("Id", "unqualified"),
]);

const defaultIdAttributes = Object.freeze(
  ["Id", "ID", "id"].map((localName) => frozenEntry(localName, "unqualified")),
);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertParsableNCName(value: unknown, label: string): asserts value is string {
  if (typeof value !== "string" || !ncNamePattern.test(value)) {
    throw new Error(`${label} must be an NCName`);
  }
  if (!parsableNcNamePattern.test(value)) {
    throw new Error(`${label} has a character beyond U+FFFF, which the XML parser cannot read`);
  }
}

function rejectUnknownProperties(value: Record<string, unknown>, known: string[], label: string) {
  const unknown = Object.keys(value).find((key) => !known.includes(key));
  if (unknown !== undefined) {
    throw new Error(`${label} has an unknown property \`${unknown}\``);
  }
}

function validNamespace(namespace: unknown, localName: string, label: string): NamespaceSpec {
  const reserved = `${label} names a namespace declaration: \`xmlns\` and ${xmlnsNamespace} are reserved for namespace declarations`;

  if (namespace === "unqualified" || namespace === "any") {
    if (localName === "xmlns") {
      throw new Error(reserved);
    }
    return namespace;
  }
  if (!isRecord(namespace)) {
    throw new Error(
      `${label}.namespace must be "unqualified", "any" or an object with a \`uri\` and an optional \`prefix\``,
    );
  }
  rejectUnknownProperties(namespace, ["uri", "prefix"], `${label}.namespace`);

  const { uri, prefix } = namespace;
  if (typeof uri !== "string" || uri === "") {
    throw new Error(
      `${label}.namespace.uri must be a non-empty string; write "unqualified" for an attribute in no namespace`,
    );
  }
  if (prefix !== undefined) {
    assertParsableNCName(prefix, `${label}.namespace.prefix`);
  }
  if (uri === xmlnsNamespace || prefix === "xmlns") {
    throw new Error(reserved);
  }
  // https://www.w3.org/TR/xml-names/#xmlReserved
  if (prefix !== undefined && (prefix === "xml") !== (uri === xmlNamespace)) {
    throw new Error(
      `${label}.namespace separates the \`xml\` prefix from ${xmlNamespace}; the two only go together`,
    );
  }

  return prefix === undefined ? { uri } : { uri, prefix };
}

function validEntry(entry: unknown, label: string): Readonly<IdAttribute> {
  if (typeof entry === "string") {
    const localName = JSON.stringify(entry);
    throw new Error(
      `${label} is a string. Write { localName: ${localName}, namespace: "unqualified" } for the attribute in no namespace, ` +
        `or { localName: ${localName}, namespace: "any" } to match it in any namespace, as version 6 did.`,
    );
  }
  if (!isRecord(entry)) {
    throw new Error(`${label} must be an object with a \`localName\` and a \`namespace\``);
  }
  rejectUnknownProperties(entry, ["localName", "namespace"], label);

  const { localName, namespace } = entry;
  assertParsableNCName(localName, `${label}.localName`);

  return frozenEntry(localName, validNamespace(namespace, localName, label));
}

export function resolveIdAttributes({
  idAttributes,
  idAttribute,
  idMode,
}: IdAttributeOptions): ReadonlyArray<Readonly<IdAttribute>> {
  if ([idAttributes, idAttribute, idMode].filter((option) => option != null).length > 1) {
    throw new Error("Only one of `idAttributes`, `idAttribute` and `idMode` can be given");
  }

  if (idMode != null) {
    if (idMode !== "wssecurity") {
      throw new Error('`idMode` must be "wssecurity"');
    }
    return WS_SECURITY_ID_ATTRIBUTES;
  }
  if (idAttribute != null) {
    return Object.freeze([validEntry(idAttribute, "idAttribute")]);
  }
  if (idAttributes != null) {
    if (!Array.isArray(idAttributes)) {
      throw new Error("`idAttributes` must be an array");
    }
    return Object.freeze(
      Array.from(idAttributes, (entry, index) => validEntry(entry, `idAttributes[${index}]`)),
    );
  }

  return defaultIdAttributes;
}

function isNamespaceDeclaration(attr: Attr): boolean {
  return attr.namespaceURI === xmlnsNamespace || declaredPrefix(attr) !== undefined;
}

function matches(attr: Attr, { localName, namespace }: IdAttribute): boolean {
  if (attr.localName !== localName || isNamespaceDeclaration(attr)) {
    return false;
  }
  if (namespace === "any") {
    return true;
  }
  // xmldom reports no namespace as undefined on a parsed attribute and as null on an added one.
  // It reports none either for an attribute whose prefix is not declared, which DOM and XPath
  // lookups for the unprefixed name find as well.
  return namespace === "unqualified" ? !attr.namespaceURI : attr.namespaceURI === namespace.uri;
}

export function findIdAttribute(
  element: Element,
  idAttributes: ReadonlyArray<IdAttribute>,
): Attr | undefined {
  const attributes = Array.from(element.attributes);
  for (const idAttribute of idAttributes) {
    const attribute = attributes.find((attr) => matches(attr, idAttribute));
    if (attribute !== undefined) {
      return attribute;
    }
  }
  return undefined;
}

export function indexElementsById(
  doc: Document,
  idAttributes: ReadonlyArray<IdAttribute>,
): Map<string, Element[]> {
  const elementsById = new Map<string, Element[]>();
  for (const element of Array.from(doc.getElementsByTagName("*"))) {
    const { attributes } = element;
    for (let i = 0; i < attributes.length; i++) {
      const attr = attributes[i];
      if (idAttributes.some((idAttribute) => matches(attr, idAttribute))) {
        const elements = elementsById.get(attr.value);
        if (elements === undefined) {
          elementsById.set(attr.value, [element]);
        } else if (elements[elements.length - 1] !== element) {
          elements.push(element);
        }
      }
    }
  }
  return elementsById;
}

function hexDigit(byte: number): number {
  if (byte >= 0x30 && byte <= 0x39) {
    return byte - 0x30;
  }
  const letter = byte | 0x20;
  return letter >= 0x61 && letter <= 0x66 ? letter - 0x57 : NaN;
}

// Decodes in place, and leaves what is not an escape as it is: the fragment is read before the
// signature is checked, so this must neither throw nor allocate per escape.
function unescapeUri(value: string): string {
  const bytes = Buffer.from(value, "utf8");
  let length = 0;
  for (let i = 0; i < bytes.length; i++) {
    const unescaped =
      bytes[i] === 0x25 ? hexDigit(bytes[i + 1]) * 16 + hexDigit(bytes[i + 2]) : NaN;
    if (Number.isNaN(unescaped)) {
      bytes[length++] = bytes[i];
    } else {
      bytes[length++] = unescaped;
      i += 2;
    }
  }
  return bytes.toString("utf8", 0, length);
}

// Another verifier may collapse the whitespace of the xs:anyURI and reverse its URI escaping
// before it reads the fragment: https://www.w3.org/TR/xptr-framework/#escapingModel
function isSchemeFragment(fragment: string): boolean {
  return schemeFragmentPattern.test(unescapeUri(fragment));
}

export type SameDocumentUri = { form: "document" } | { form: "id"; id: string };
type ReferenceUri =
  | SameDocumentUri
  | { form: "xpointer" }
  | { form: "percentOrWhitespace" }
  | { form: "unsupported" };

// Only an empty URI and "#" followed by an ID are dereferenced, and a fragment in XPointer scheme
// syntax is never an ID: https://www.w3.org/TR/xmldsig-core1/#sec-ReferenceProcessingModel
// Neither is one with "%" or whitespace, which another verifier may read as another ID.
export function parseReferenceUri(uri: string): ReferenceUri {
  if (uri === "") {
    return { form: "document" };
  }
  const fragment = uri.startsWith("#") ? uri.substring(1) : "";
  if (fragment === "") {
    return { form: "unsupported" };
  }
  if (isSchemeFragment(fragment)) {
    return { form: "xpointer" };
  }
  return percentOrWhitespacePattern.test(fragment)
    ? { form: "percentOrWhitespace" }
    : { form: "id", id: fragment };
}

// lookupPrefix() returns a prefix that a nearer declaration rebinds, and "" for the default
// namespace.
function findPrefixInScope(element: Element, uri: string): string | undefined {
  for (const [prefix, bound] of findNamespaceBindings(element)) {
    if (prefix !== "" && bound === uri && element.lookupNamespaceURI(prefix) === uri) {
      return prefix;
    }
  }
  return undefined;
}

export function addIdAttribute(
  element: Element,
  { localName, namespace }: IdAttribute,
  value: string,
): void {
  if (typeof namespace === "string") {
    element.setAttribute(localName, value);
    return;
  }
  const { uri } = namespace;
  // The xml prefix is bound without a declaration: https://www.w3.org/TR/xml-names/#xmlReserved
  if (uri === xmlNamespace) {
    element.setAttributeNS(uri, `xml:${localName}`, value);
    return;
  }

  const prefix = namespace.prefix ?? findPrefixInScope(element, uri);
  if (prefix === undefined) {
    throw new Error(
      `Cannot add the ${localName} attribute to an element: its entry names no prefix, and no prefix is bound to ${uri} there`,
    );
  }
  const boundNamespace = element.lookupNamespaceURI(prefix);
  if (boundNamespace == null) {
    element.setAttributeNS(xmlnsNamespace, `xmlns:${prefix}`, uri);
  } else if (boundNamespace !== uri) {
    throw new Error(
      `Cannot add the ${prefix}:${localName} attribute to an element: the prefix ${prefix} is bound to ${boundNamespace} there, not to ${uri}`,
    );
  }
  element.setAttributeNS(uri, `${prefix}:${localName}`, value);
}
