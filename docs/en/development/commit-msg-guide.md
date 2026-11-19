# Semantic Commit Messages

Using consistent commit messages makes it easy to generate changelogs and scan Git history (for example, filtering out style-only changes).

## Format

```text
<type>(<scope>): <subject>
```

`<scope>` is optional. Omit the parentheses when there is no scope.

### Example

```text
feat: add hat wobble
^--^  ^------------^
|     |
|     +-> Summary in imperative present tense
|
+-------> Type: chore, ci, docs, feat, fix, perf, refactor, style, or test
```

## Types and Scopes

| Type | Use for |
| --- | --- |
| `feat` | New user-facing feature (not build-script features) |
| `fix` | User-facing bug fix (not build-script fixes) |
| `docs` | Documentation changes |
| `style` | Formatting, whitespace, or lint-only edits with no behavior change |
| `refactor` | Code restructuring that neither fixes a bug nor adds a feature |
| `test` | Adding or updating tests with no production code change |
| `perf` | Performance improvements |
| `ci` | CI workflow and script updates (for example, `.github/workflows/*.yml`) |
| `chore` | Maintenance tasks such as dependency updates or build scripts |

Common `<scope>` values include `init`, `runner`, `watcher`, `config`, `web-server`, and `proxy`. Leave `<scope>` empty for repo-wide changes or changes that span multiple components.

## Subject, Body, and Footer

- **Subject (first line)**: Keep under `72` characters, write both `<type>` and `<scope>` in lowercase, use the imperative present tense (`change`, not `changed` or `changes`), and follow with a blank line.
- **Body**: Write in the imperative present tense. Explain why the change is needed and how it differs from previous behavior.
- **Footer (referencing issues)**: List closed issues on a separate line prefixed with `Closes`:

```text
Closes #234
```

For multiple issues:

```text
Closes #123, #245, #992
```

## References

- <https://www.conventionalcommits.org>
- <https://seesparkbox.com/foundry/semantic_commit_messages>
- <http://karma-runner.github.io/1.0/dev/git-commit-msg.html>
- <https://wadehuanglearning.blogspot.com/2019/05/commit-commit-commit-why-what-commit.html>
