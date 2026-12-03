# Branch protection

These settings belong on `main` in the GitHub repository settings. They are not something a workflow file can turn on by itself.

Recommended:

- Require a pull request before merging.
- Require the **CI** status check (`test` on Node 20 and Node 22) to pass.
- Dismiss stale approvals when new commits are pushed.
- Do not allow force-pushes.
- Do not allow deletions of `main`.
- Keep at least one approving review when more than one maintainer is active.

A fresh repository often has no protection until a person with admin rights saves that form. Treat a missing check as an operational gap, not as a property of the source tree.
