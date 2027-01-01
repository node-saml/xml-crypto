# Security policy

## Supported versions

We fix only the latest major version. If you need a fix in an older version, open a pull request
that backports it after the fix is public.

## Reporting a vulnerability

Do not open a public issue or pull request. Find the library that has the problem, and report it
privately to that project only:

- [xml-crypto](https://github.com/node-saml/xml-crypto/security/advisories/new): how an XML
  signature is created or checked.
- [node-saml](https://github.com/node-saml/node-saml/security/advisories/new): how a SAML message is
  created, read, or validated.
- Any other library: follow the security policy of that project. It is best to fix a problem in the
  library that has it, because then everyone who uses that library gets the fix.

Keep the report short. Describe one vulnerability in each report, and include:

- the version that you tested (test the latest release first)
- the smallest code, options, and XML that show the problem
- what an attacker gains, and what they need first, such as a document with a valid signature

Run the code yourself before you send the report. Use test keys. Do not send private keys or personal
data.

## Denial of service

Report it privately only if a few small documents, without a valid signature, can crash or hang the
server. Open a public issue for anything else that is slow or uses too much memory. Your application
must limit the size and rate of requests.
