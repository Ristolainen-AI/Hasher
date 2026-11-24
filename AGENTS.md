# Repository Guidelines

## Project Structure and Local Development

Hasher is at its initial setup. The repository has no source tree, tests, assets, or build manifest yet. When adding the first runnable component, document its entry point, prerequisites, and exact build and run commands in a root README. Include the working directory if a command must run from a subdirectory.

## Coding Style and Testing

Choose indentation and naming conventions appropriate to the language introduced by the first implementation. If you introduce a formatter or linter, commit its configuration and document how to run it locally.

The repository has no test runner or coverage threshold yet. With the first tested feature, document the test command, file naming pattern, and test location so the next contributor can add a test that the runner discovers.

## Commits and Pull Requests

There is no commit history to establish a message convention. Use a short imperative subject that identifies the change, such as `Document the local build command`. In a pull request, describe the intended behavior and how you verified it. Link the relevant issue when one exists.

## Codex Delegation

Use the strongest configured model for design decisions and final acceptance. Handle small, obvious edits directly. Delegate substantive coding to the named `implementer` with a defined scope, relevant constraints, and testable acceptance criteria.

For risky changes involving authentication, concurrency, data migrations, or public APIs, start the named `reviewer` with fresh context (`fork_turns="none"`). Provide the intent, acceptance criteria, and exact diff or working-tree scope for independent review. Route required fixes to the implementer and verify them before acceptance. Use each role’s pinned model and reasoning effort.
