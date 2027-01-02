/// <reference lib="dom" preserve="true" />

import type {
  CanonicalizationOrTransformationAlgorithm,
  CanonicalizationOrTransformationAlgorithmProcessOptions,
  NamespacePrefix,
} from "./types";
import { NamespaceScope } from "./namespace-scope";
import * as utils from "./utils";
import * as isDomNode from "@xmldom/is-dom-node";
import { deprecate } from "util";

const warnInclusiveNamespacesNamespace = deprecate(
  () => {},
  "Reading an `InclusiveNamespaces` element that is not in the `http://www.w3.org/2001/10/xml-exc-c14n#` namespace is deprecated, and a signature that has one will not verify in version 7.0. Sign those documents again.",
  "XML_CRYPTO_INCLUSIVE_NAMESPACES_NAMESPACE",
);

// https://www.w3.org/TR/xml-exc-c14n/#sec-Use
export function warnUnlessExclusiveC14nNamespace(inclusiveNamespaces: Element): void {
  if (inclusiveNamespaces.namespaceURI !== "http://www.w3.org/2001/10/xml-exc-c14n#") {
    warnInclusiveNamespacesNamespace();
  }
}

type NamespaceLookup = { scope: NamespaceScope; inclusivePrefixes: Set<string> };

export class ExclusiveCanonicalization implements CanonicalizationOrTransformationAlgorithm {
  protected includeComments = false;

  constructor() {
    this.includeComments = false;
  }

  attrCompare(a, b) {
    if (!a.namespaceURI && b.namespaceURI) {
      return -1;
    }
    if (!b.namespaceURI && a.namespaceURI) {
      return 1;
    }

    const left = a.namespaceURI + a.localName;
    const right = b.namespaceURI + b.localName;

    if (left === right) {
      return 0;
    } else if (left < right) {
      return -1;
    } else {
      return 1;
    }
  }

  nsCompare(a, b) {
    const attr1 = a.prefix;
    const attr2 = b.prefix;
    if (attr1 === attr2) {
      return 0;
    }
    return attr1.localeCompare(attr2);
  }

  renderAttrs(node) {
    let i;
    let attr;
    const res: string[] = [];
    const attrListToRender: Attr[] = [];

    if (isDomNode.isCommentNode(node)) {
      return this.renderComment(node);
    }

    if (node.attributes) {
      for (i = 0; i < node.attributes.length; ++i) {
        attr = node.attributes[i];
        if (attr.name === "xmlns" || attr.prefix === "xmlns") {
          continue;
        }
        attrListToRender.push(attr);
      }
    }

    attrListToRender.sort(this.attrCompare);

    for (attr of attrListToRender) {
      res.push(" ", attr.name, '="', utils.encodeSpecialCharactersInAttribute(attr.value), '"');
    }

    return res.join("");
  }

  /**
   * Create the string of all namespace declarations that should appear on this element
   *
   * @param {Node} node. The node we now render
   * @param {Array} prefixesInScope. The prefixes defined on this node
   *                parents which are a part of the output set
   * @param {String} defaultNs. The current default namespace
   * @param lookup Replaces `prefixesInScope` and `inclusiveNamespacesPrefixList` when
   *   {@link process} gives it.
   * @return {String}
   * @deprecated Will be private in 7.0. Call {@link process} instead of calling or overriding it.
   * @api private
   */
  renderNs(
    node,
    prefixesInScope,
    defaultNs,
    defaultNsForPrefix,
    inclusiveNamespacesPrefixList: string[],
    lookup?: NamespaceLookup,
  ) {
    utils.warnOutsideProcess(this);
    let i;
    let attr;
    const res: string[] = [];
    let newDefaultNs = defaultNs;
    const nsListToRender: NamespacePrefix[] = [];
    const currNs = node.namespaceURI || "";

    const isInScope = (prefix: string, namespaceURI: string) =>
      lookup
        ? lookup.scope.isBound(prefix, namespaceURI)
        : utils.isPrefixInScope(prefixesInScope, prefix, namespaceURI);
    const isInclusive = (prefix: string) =>
      lookup
        ? lookup.inclusivePrefixes.has(prefix)
        : inclusiveNamespacesPrefixList.includes(prefix);
    const renderDeclaration = (prefix: string, namespaceURI: string) => {
      nsListToRender.push({ prefix, namespaceURI });
      if (lookup) {
        lookup.scope.bind(prefix, namespaceURI);
      } else {
        prefixesInScope.push({ prefix, namespaceURI });
      }
    };

    //handle the namespaceof the node itself
    if (node.prefix) {
      const namespaceURI = node.namespaceURI || defaultNsForPrefix[node.prefix];
      if (!isInScope(node.prefix, namespaceURI)) {
        renderDeclaration(node.prefix, namespaceURI);
      }
    }

    const currentDefaultNs = node.prefix
      ? (node.getAttributeNode("xmlns")?.value ?? defaultNs)
      : currNs;
    if ((!node.prefix || isInclusive("#default")) && defaultNs !== currentDefaultNs) {
      newDefaultNs = currentDefaultNs;
      res.push(' xmlns="', utils.encodeSpecialCharactersInAttribute(newDefaultNs), '"');
    }

    //handle the attributes namespace
    if (node.attributes) {
      for (i = 0; i < node.attributes.length; ++i) {
        attr = node.attributes[i];

        //handle all prefixed attributes that are included in the prefix list and where
        //the prefix is not defined already
        if (
          attr.prefix === "xmlns" &&
          !isInScope(attr.localName, attr.value) &&
          isInclusive(attr.localName)
        ) {
          renderDeclaration(attr.localName, attr.value);
        }

        //handle all prefixed attributes that are not xmlns definitions and where
        //the prefix is not defined already
        if (
          attr.prefix &&
          !isInScope(attr.prefix, attr.namespaceURI) &&
          attr.prefix !== "xmlns" &&
          attr.prefix !== "xml"
        ) {
          renderDeclaration(attr.prefix, attr.namespaceURI);
        }
      }
    }

    nsListToRender.sort(this.nsCompare);

    //render namespaces
    for (const p of nsListToRender) {
      const namespaceURI = utils.encodeSpecialCharactersInAttribute(p.namespaceURI);
      res.push(" xmlns:", p.prefix, '="', namespaceURI, '"');
    }

    return { rendered: res.join(""), newDefaultNs: newDefaultNs };
  }

  /**
   * @param node Node
   * @deprecated Will be private in 7.0. Call {@link process} instead of calling or overriding it.
   */
  processInner(
    node,
    prefixesInScope,
    defaultNs,
    defaultNsForPrefix,
    inclusiveNamespacesPrefixList: string[],
    lookup?: NamespaceLookup,
  ) {
    utils.warnOutsideProcess(this);
    if (isDomNode.isDocumentNode(node)) {
      const res: string[] = [];
      for (let i = 0; i < node.childNodes.length; i++) {
        const child = node.childNodes[i];
        if (isDomNode.isCommentNode(child)) {
          if (this.includeComments) {
            res.push(this.renderComment(child, true));
          }
          continue;
        }
        if (utils.isCanonicalDocumentChild(child)) {
          res.push(
            /* eslint-disable-next-line deprecation/deprecation */
            this.processInner(
              child,
              prefixesInScope,
              defaultNs,
              defaultNsForPrefix,
              inclusiveNamespacesPrefixList,
              lookup,
            ),
          );
        }
      }
      return res.join("\n");
    }
    if (isDomNode.isCommentNode(node)) {
      return this.renderComment(node);
    }
    if (isDomNode.isProcessingInstructionNode(node)) {
      return utils.renderProcessingInstruction(node);
    }
    if (node.data) {
      return utils.encodeSpecialCharactersInText(node.data);
    }

    if (isDomNode.isElementNode(node)) {
      /* eslint-disable-next-line deprecation/deprecation */
      const ns = this.renderNs(
        node,
        prefixesInScope,
        defaultNs,
        defaultNsForPrefix,
        inclusiveNamespacesPrefixList,
        lookup,
      );
      const res = ["<", node.tagName, ns.rendered, this.renderAttrs(node), ">"];

      const mark = lookup?.scope.mark() ?? 0;
      for (let i = 0; i < node.childNodes.length; ++i) {
        res.push(
          /* eslint-disable-next-line deprecation/deprecation */
          this.processInner(
            node.childNodes[i],
            prefixesInScope.slice(0),
            ns.newDefaultNs,
            defaultNsForPrefix,
            inclusiveNamespacesPrefixList,
            lookup,
          ),
        );
        lookup?.scope.restore(mark);
      }

      res.push("</", node.tagName, ">");
      return res.join("");
    }

    throw new Error(`Unable to exclusive canonicalize node type: ${node.nodeType}`);
  }

  // Thanks to deoxxa/xml-c14n for comment renderer
  renderComment(node: Comment, documentChild = false) {
    if (!this.includeComments) {
      return "";
    }

    const encodedText = utils.encodeSpecialCharactersInText(node.data);
    if (documentChild) {
      return `<!--${encodedText}-->`;
    }

    const isOutsideDocument = node.ownerDocument === node.parentNode;
    let isBeforeDocument = false;
    let isAfterDocument = false;

    if (isOutsideDocument) {
      let nextNode: ChildNode | null = node;
      let previousNode: ChildNode | null = node;

      while (nextNode != null) {
        if (nextNode === node.ownerDocument.documentElement) {
          isBeforeDocument = true;
          break;
        }

        nextNode = nextNode.nextSibling;
      }

      while (previousNode != null) {
        if (previousNode === node.ownerDocument.documentElement) {
          isAfterDocument = true;
          break;
        }

        previousNode = previousNode.previousSibling;
      }
    }

    const afterDocument = isAfterDocument ? "\n" : "";
    const beforeDocument = isBeforeDocument ? "\n" : "";
    return `${afterDocument}<!--${encodedText}-->${beforeDocument}`;
  }

  /**
   * Perform canonicalization of the given node
   *
   * @api public
   */
  process(
    node: Element | Document,
    options: CanonicalizationOrTransformationAlgorithmProcessOptions,
  ): string {
    options = options || {};
    const elem = isDomNode.isDocumentNode(node) ? node.documentElement : node;
    let inclusiveNamespacesPrefixList = options.inclusiveNamespacesPrefixList || [];
    const defaultNs = options.defaultNs || "";
    const defaultNsForPrefix = options.defaultNsForPrefix || {};
    const ancestorNamespaces = options.ancestorNamespaces || [];

    /**
     * If the inclusiveNamespacesPrefixList has not been explicitly provided then look it up in CanonicalizationMethod/InclusiveNamespaces
     */
    if (!utils.isArrayHasLength(inclusiveNamespacesPrefixList)) {
      const CanonicalizationMethod = utils.findChildren(node, "CanonicalizationMethod");
      if (CanonicalizationMethod.length !== 0) {
        const inclusiveNamespaces = utils.findChildren(
          CanonicalizationMethod[0],
          "InclusiveNamespaces",
        );
        if (inclusiveNamespaces.length !== 0) {
          warnUnlessExclusiveC14nNamespace(inclusiveNamespaces[0]);
          // PrefixList is NMTOKENS, delimited by XML white space:
          // https://www.w3.org/TR/xml-exc-c14n/#sec-Use
          inclusiveNamespacesPrefixList = (
            inclusiveNamespaces[0].getAttribute("PrefixList") || ""
          ).split(/[ \t\r\n]+/);
        }
      }
    }

    /**
     * If you have a PrefixList then use it and the ancestors to add the necessary namespaces
     */
    const inclusivePrefixes = new Set(
      Array.isArray(inclusiveNamespacesPrefixList)
        ? inclusiveNamespacesPrefixList.filter((prefix) => prefix !== "")
        : [],
    );
    const ancestorBindings = new Map(
      ancestorNamespaces.map(({ prefix, namespaceURI }) => [prefix, namespaceURI]),
    );
    const ancestorDefaultNs = ancestorNamespaces.find(({ prefix }) => prefix === "")?.namespaceURI;
    for (const prefix of inclusivePrefixes) {
      if (prefix === "#default") {
        if (ancestorDefaultNs !== undefined && !elem.hasAttribute("xmlns")) {
          elem.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns", ancestorDefaultNs);
        }
        continue;
      }
      const namespaceURI = ancestorBindings.get(prefix);
      if (namespaceURI !== undefined) {
        elem.setAttributeNS("http://www.w3.org/2000/xmlns/", `xmlns:${prefix}`, namespaceURI);
      }
    }

    // An override may read or change the lists, so it still gets them. A JavaScript caller may give
    // the PrefixList as a string, which has no prefixes to index.
    const usesLists =
      utils.overridesInternals(this, ExclusiveCanonicalization.prototype) ||
      !Array.isArray(inclusiveNamespacesPrefixList);
    const lookup = usesLists ? undefined : { scope: new NamespaceScope(), inclusivePrefixes };

    return utils.insideProcess(this, ExclusiveCanonicalization.prototype, () =>
      /* eslint-disable-next-line deprecation/deprecation */
      this.processInner(
        node,
        [],
        defaultNs,
        defaultNsForPrefix,
        inclusiveNamespacesPrefixList,
        lookup,
      ),
    );
  }

  getAlgorithmName() {
    return "http://www.w3.org/2001/10/xml-exc-c14n#";
  }
}

export class ExclusiveCanonicalizationWithComments extends ExclusiveCanonicalization {
  constructor() {
    super();
    this.includeComments = true;
  }

  getAlgorithmName() {
    return "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
  }
}
