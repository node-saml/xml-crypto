# AGENTS.md

How we maintain this project, for any agent or person changing it. `README.md` documents how to use
the library.

`xml-crypto` creates and verifies XML digital signatures for Node.js. It decides which XML a
signature covers and whether that signature is valid, so a bug here becomes an authentication bypass
in every application that uses it, such as through `node-saml`.

## Goals

People choose this library because they want something secure. Treat every change as
security-relevant. When goals conflict, this is the order:

1. **Secure.** The easy way to use the library is the secure way.
2. **Spec-compliant.** Behavior follows XML Signature and the canonicalization specifications, and the
   change cites them.
3. **Compatible, as semver defines it.** We are willing to break callers to remove a footgun, but
   only in a major. Rejecting input that was accepted only because of a bug is a fix, not a break,
   unless `README.md` says that input is accepted.

## This file

- **It wins over precedent.** The code carries years of contributions, and some predate these
  standards. An existing pattern that contradicts a rule here is a debt, not permission to copy it.
- **It holds direction, not notes.** Something true of one function, option, or bug belongs in the
  code it describes, as a short comment or a test. Don't add a rule here because of the change you
  are working on.
- **It changes only when the maintainer asks.**

## Working on a change

- The maintainer decides what gets worked on, opened, and merged. Verify that a problem is real
  before proposing work on it, and say what you verified and how.
- Read the implementation, tests, `README.md`, and public API involved before changing behavior.
  Don't infer behavior from a name or an issue description when the repository can answer.
- Keep a change to the problem it was asked to solve. Report other problems you find; don't fix them
  in the same change.
- Within that scope, be complete. Check signing and verifying, inclusive and exclusive
  canonicalization, and the synchronous and asynchronous methods. Say in the pull request which ones
  the change reaches.
- Run `npm run build && npm test && npm run lint` before calling work done. Report what you ran and
  what you didn't.
- Fill in the pull request template. Say what changes for existing callers, and whether that makes
  it a patch, minor, or major.
- Write a pull request or an issue for someone who was not there. Leave out how you got to the
  change, what you will do next, and notes for the maintainer.
- We fix only the latest major version, so don't propose a backport. Someone who needs one can
  contribute it, as `SECURITY.md` describes.
- Don't edit what is generated: `lib/` by the build, and `CHANGELOG.md` from merged pull requests.

## Security

- **Return only the XML that was signed.** Verification gives the caller the exact XML that the
  signature covers, and only after every reference and the signature value are valid. Otherwise it
  gives nothing. This is the most important rule here.
- **Treat the document as hostile until it is verified.** That includes the signature itself: its
  references, transforms, algorithms, and key information. Be careful with values from it in an XPath
  expression, and never widen what a reference can select.
- **Trust in a key comes from the caller, never from the document.** An included key is untrusted, even
  if the signature covers it, until it is checked against something the caller trusts, such as a root
  certificate. Never let a public key be used as an HMAC secret.
- **Change canonical output only to follow the specification.** It is what gets signed, so one
  different byte breaks signatures. Say in the pull request which existing signatures stop verifying.
- **Fail closed.** Never make a check more permissive to get a test green or to ease a migration. If
  input you believe is legitimate is rejected, establish whether the check is wrong.
- **Reject ambiguity rather than resolving it.** When a document admits two readings, such as two
  elements with the same ID, refuse it. Don't pick one, not even "the one that verifies."
- **Compare secrets in constant time**, such as an HMAC. A test can't catch the difference.
- **Say why.** Reject with a specific error. It is how an integrator tells a misconfiguration from an
  attack.
- **Prove it.** An invariant that no test can fail is not an invariant. When you add or change one,
  add the test that catches its violation, and watch it fail first.

## Make the caller choose

A default that makes a security decision for the caller is a footgun: the caller lives with the
consequence and never learns there was a choice.

- **A security-relevant option has no default.** Leaving it out throws, naming the option. Where a
  default is unavoidable, it is the secure one, or it does nothing.
- When requiring the choice would break existing callers, add the option now, warn when it is left
  out, and require it in the next major.
- Dangerous but legitimate behavior, such as HMAC, stays off until the caller asks for it by name.
- Validate options as early as possible, including their types: a JavaScript caller can pass the
  string `"false"`.
- Document the choice in `README.md`, with the sensible values and their trade-offs. An option change
  that doesn't reach `README.md` isn't finished.

## Compatibility

Everything exported from `src/index.ts` is public API, including types. Adding a required option,
renaming or removing a field, and tightening a default are all breaking. So is dropping a Node
version. Changes confined to tests, CI, or `devDependencies` are not.

`engines` in `package.json` is the contract for Node versions. Shipped code has to work on the oldest
of them, and development tooling on every version CI runs.

Removing a deprecated API is part of the work, not a someday:

1. Make sure callers can move to the replacement within the current major.
2. Mark the old API `@deprecated`, naming the replacement and the reason in one line. Warn at runtime
   too where that is possible, because a JavaScript caller does not see the tag.
3. Show the migration in `README.md`, in code.
4. Keep it working and tested until the next major, then remove it.

## Tests

Tests protect durable, observable behavior: what the library accepts, rejects, emits, or considers
trustworthy. Add one whenever a change alters any of these.

- Test through the public API, with XML and a configuration that a real caller could have. Test a
  utility or an algorithm directly only when it has a contract of its own, such as canonicalization.
- For a bug fix, watch the regression test fail _for the reported reason_ before applying the fix. A
  test that fails for another reason proves nothing.
- Assert the specific rejection, not just that something was rejected.
- Never edit or reformat a signed fixture in `test/static/`. Its signature covers the exact bytes.
  Generate a new one instead, and keep the directory in `.prettierignore`.
- Don't share mutable state between tests. They run in random order.
- Don't write tests to raise coverage or to check deprecation warnings. Uncovered code is either
  inadequately tested behavior or unnecessary; find out which.

## Code and comments

Tooling owns style: strict TypeScript, ESLint, and Prettier. Don't hand-format or work around a rule.

Code describes itself. Name things well and keep functions small, so that the _what_ and the _how_
don't need prose that goes stale.

- Comment only what the code cannot say: why it is done, or what would break if it were done the
  obvious way. Keep it to a line or two, next to the code it is about.
- Comment on a hazard only when a test can't practically catch it.
- Don't narrate history. That belongs in the commit message and the pull request.
- Cite the specification where the code implements it, by section and URL; don't quote it. Link an
  issue only for an edge case that someone might otherwise "fix".
- In tests, the `it()` name is usually the whole comment.
- Write `README.md`, `SECURITY.md`, the templates, pull requests, issues, and comments on them for
  readers whose first language is not English. Use short, active sentences with one idea each, and
  one term for each concept. Don't use idioms or contractions there.
- `/** */` is for exported API, and documents its contract: parameters, results, what throws, and
  what is deprecated.
