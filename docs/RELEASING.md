# Releasing zero-harm-ai-probe

Releases go to [PyPI](https://pypi.org/p/zero-harm-ai-probe) through
[`.github/workflows/release.yml`](../.github/workflows/release.yml), using
PyPI's [trusted publishing](https://docs.pypi.org/trusted-publishers/):
GitHub Actions proves which repository and workflow it is, so no PyPI
password or API token is stored anywhere.

## One-time setup

### 1. GitHub environments

In the repository, open **Settings > Environments** and create two:

| Environment | Settings |
| --- | --- |
| `testpypi` | No protection needed. |
| `pypi` | **Required reviewers:** the maintainers who may approve a release. Under **Deployment branches and tags**, choose "Selected branches and tags" and add the tag rule `v*`. |

The `pypi` reviewers are what keeps anything from reaching PyPI without a
person saying yes.

### 2. PyPI and TestPyPI publishers

TestPyPI is a separate site with its own account. On each site, sign in and
open **Your account > Publishing**
([PyPI](https://pypi.org/manage/account/publishing/),
[TestPyPI](https://test.pypi.org/manage/account/publishing/)). Before the first
release the project does not exist yet, so add a **pending publisher** under
"GitHub", with these values:

| Field | PyPI | TestPyPI |
| --- | --- | --- |
| PyPI Project Name | `zero-harm-ai-probe` | `zero-harm-ai-probe` |
| Owner | `Zero-Harm-AI` | `Zero-Harm-AI` |
| Repository name | `zero-harm-ai-probe` | `zero-harm-ai-probe` |
| Workflow name | `release.yml` | `release.yml` |
| Environment name | `pypi` | `testpypi` |

The first successful upload turns the pending publisher into the project's
publisher.

## Each release

1. Set the new version in `pyproject.toml` and
   `src/zero_harm_ai_probe/__init__.py` (and in `uv.lock`, with `uv lock`).
2. In `CHANGELOG.md`, replace "(unreleased)" with the date, and describe
   anything that changes config or report fields.
3. Commit, push to `main`, and wait for CI to pass.
4. Tag the commit and push the tag:

   ```bash
   git tag v0.1.0
   git push origin v0.1.0
   ```

5. The workflow runs ruff and the tests, checks that the tag matches the
   version, builds the package, publishes it to TestPyPI, and installs it
   back from TestPyPI on Linux and macOS to run `zhai-probe --version`,
   `--init` and `--check`.
6. The `pypi` job then waits. Open the run in the **Actions** tab, check the
   TestPyPI page if you like, and choose **Review deployments > Approve**.
7. After the PyPI upload succeeds, the `github-release` job creates the
   GitHub release page for the tag. Its notes are that version's section of
   `CHANGELOG.md` (the lines under `## <version> (<date>)`, up to the next
   `## ` heading), and the wheel and source archive are attached. Versions
   such as `0.2.0rc1` are marked as pre-releases. If the PyPI job fails or is
   rejected, no release page is created. Re-running the job updates the notes
   and files of the existing page.

The build job already checks that `CHANGELOG.md` has a section for the
tagged version and that its heading no longer says "(unreleased)", so a
missing or undated entry stops the release before anything is published.

To try step 5 without releasing, use **Actions > Release > Run workflow**
on a branch. It publishes to TestPyPI only. A version can be uploaded to
TestPyPI or PyPI only once, so bump the version (for example `0.1.1.dev1`)
before trying again with changed code.
