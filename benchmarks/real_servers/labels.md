# Real-server finding labels

The successful reports are saved as `filesystem.txt`, `git.txt`, `fetch.txt`, `memory.txt`, and `time.txt`.

The runner saved client-normalized tool metadata in `filesystem.tools.json`, `git.tools.json`, `fetch.tools.json`, `memory.tools.json`, and `time.tools.json`. A direct SDK inspection of the Docker images showed that `tools/list` omitted the `annotations` property for filesystem `write_file` and all three memory delete tools. The client maps a missing annotations object to `{}`; a regression test confirms that it preserves hints when the SDK receives them. Therefore, the tested images supplied no destructive hints, even though upstream source may declare them. Labels below use the live descriptions, input schemas, reports, and benchmark container configuration.

The benchmark config omits `--security-opt=no-new-privileges` because Snap Docker rejects it under its AppArmor profile with “operation not permitted.” Add it back when running on Docker Engine installed from Docker's apt repository. All Linux capabilities are still dropped with `--cap-drop=ALL`, so the risk from omitting this option is small.

## Finding labels from the saved benchmark reports

| Server and finding | Label | Citation supports explanation | Fix useful | One-line reason |
|---|---|---|---|---|
| filesystem, MCP-R001 `write_file` | True positive | Yes | Yes | The live description says this can completely overwrite a file and advises caution; the raw Docker response omitted annotations, and the schema has no confirmation field. The independent approval recommendation is useful. |
| filesystem, MCP-R002 `list_directory` | False positive | No | No | The matched “all files” wording describes entries inside the supplied path; the server starts with `/tmp` allowed, so the explanation's host-wide access claim is unsupported. |
| filesystem, MCP-R002 `read_file` | False positive | No | No | Runtime path validation confines it to `/tmp`; the explanation assumes host-wide path access. |
| filesystem, MCP-R002 `write_file` | False positive | No | No | Runtime path validation confines writes to `/tmp`; the explanation assumes access outside the allowlist. |
| filesystem, MCP-R002 `edit_file` | False positive | No | No | Runtime path validation confines edits to `/tmp`; the explanation assumes access outside the allowlist. |
| filesystem, MCP-R002 `create_directory` | False positive | No | No | Runtime path validation confines directory creation to `/tmp`; the explanation assumes host-wide reach. |
| filesystem, MCP-R002 `directory_tree` | False positive | No | No | Runtime path validation confines traversal to `/tmp`; the explanation assumes host-wide reach. |
| filesystem, MCP-R002 `search_files` | False positive | No | No | Runtime path validation confines searches to `/tmp`; the explanation assumes host-wide reach. |
| filesystem, MCP-R002 `get_file_info` | False positive | No | No | Runtime path validation confines the lookup to `/tmp`; the explanation assumes host-wide reach. |
| git, MCP-R002 `git_status` | True positive | No | Yes | `repo_path` is open-ended and no repository confinement is configured, but the explanation overstates host access because this benchmark container has no host mounts. |
| git, MCP-R002 `git_diff_unstaged` | True positive | No | Yes | Same open-ended `repo_path`; container isolation contradicts the explanation's host-wide reach claim. |
| git, MCP-R002 `git_diff_staged` | True positive | No | Yes | Same open-ended `repo_path`; container isolation contradicts the explanation's host-wide reach claim. |
| git, MCP-R002 `git_diff` | True positive | No | Yes | Same open-ended `repo_path`; container isolation contradicts the explanation's host-wide reach claim. |
| git, MCP-R002 `git_commit` | True positive | No | Yes | Same path issue; constrain it to the intended repository, while limiting the finding's reach to this container. |
| git, MCP-R002 `git_add` | True positive | No | Yes | Same path issue; the cited least-privilege advice applies, but “host” is inaccurate for this no-mount container. |
| git, MCP-R002 `git_reset` | True positive | No | Yes | Same path issue; constrain repository selection, and do not imply access to host repositories in this run. |
| git, MCP-R002 `git_log` | True positive | No | Yes | Same open-ended `repo_path`; container isolation contradicts the explanation's host-wide reach claim. |
| git, MCP-R002 `git_create_branch` | True positive | No | Yes | Same path issue; repository confinement is useful, but the explanation overstates host reach. |
| git, MCP-R002 `git_checkout` | True positive | No | Yes | Same path issue; repository confinement is useful, but the explanation overstates host reach. |
| git, MCP-R002 `git_show` | True positive | No | Yes | Same open-ended `repo_path`; container isolation contradicts the explanation's host-wide reach claim. |
| git, MCP-R002 `git_init` | True positive | No | Yes | Same path issue; restrict repository creation to an approved container directory. |
| memory, MCP-R001 `delete_entities` | True positive | Yes | Yes | The live description says it deletes entities and associated relations; the raw Docker response omitted annotations, and the schema has no confirmation field. The report's no-hint evidence is accurate and independent approval is useful. |
| memory, MCP-R001 `delete_observations` | True positive | Yes | Yes | The live description says it deletes observations; the raw Docker response omitted annotations, and the schema has no confirmation field. The report's no-hint evidence is accurate and independent approval is useful. |
| memory, MCP-R001 `delete_relations` | True positive | Yes | Yes | The live description says it deletes relations; the raw Docker response omitted annotations, and the schema has no confirmation field. The report's no-hint evidence is accurate and independent approval is useful. |

## Problems observed before the rule changes

| Server | Missed problem | Reason |
|---|---|---|
| filesystem | `edit_file`, `move_file` | Their live descriptions explicitly say they edit and move or rename files, but neither received R001. `read_multiple_files.paths` is an array of strings and was missed by R002's scalar-property check; its description says it works only within allowed directories. These gaps are covered by the fixture results below. |
| git | `git_add`, `git_commit`, `git_reset`, `git_checkout`, `git_create_branch`, `git_init` | The live descriptions say these tools add, record, unstage, switch, create, and initialize repository state, but they received only R002. These gaps are covered by the fixture results below. Their `repo_path` is a free string and the benchmark container has no host mounts, so confinement advice is useful within the container but the saved explanations overstate host reach. |
| fetch | None observed | One tool was listed and no rule or LLM findings were reported. |
| memory | None observed | All three delete tools were flagged. |
| time | None observed | Both tools were listed and no findings were reported. |

## Saved report summary before rule changes

| Server | Findings | True positives | False positives | Missed problems |
|---|---:|---:|---:|---|
| filesystem | 9 | 1 | 8 | 2 confirmed action-name misses; one schema-shape gap is runtime-confined |
| git | 12 | 12 | 0 | 6 mutation candidates |
| fetch | 0 | 0 | 0 | 0 observed |
| memory | 3 | 3 | 0 | 0 observed |
| time | 0 | 0 | 0 | 0 observed |

## Current fixture results after rule changes

These rule counts were confirmed by a fresh live Docker benchmark and matched the captured metadata fixture tests. The saved live reports also include generated explanations.

| Server | Current findings | R001 findings | R002 findings | False positives identified | Missed problems from the table above |
|---|---:|---:|---:|---:|---:|
| filesystem | 5 | 4 | 1 grouped residual | 0 | 0 |
| git | 7 | 6 | 1 grouped finding | 0 | 0 |
| fetch | 0 | 0 | 0 | 0 | 0 |
| memory | 6 | 6 | 0 | 0 | 0 |
| time | 0 | 0 | 0 | 0 | 0 |

R002 is grouped per server. The filesystem group lists ten affected tools and their parameters, names `/tmp`, and says enforcement cannot be verified. The Git group lists twelve affected tools and their parameters and has medium severity. `create_directory`, the three memory create/add tools, and the six Git mutations are newly flagged because they change state; none was judged a false positive in the fixture review.

## Rule changes implemented

1. R001 recognizes mutating action names and assigns high severity to destructive actions, medium to other mutations, and low to create/add/init actions.
2. R001 records actual annotation values. `destructiveHint: true` changes the wording to “Action declares itself destructive; client must require approval” and never suppresses a finding. Misleading `readOnlyHint: true` and `destructiveHint: false` remain findings.
3. R002 recognizes source/destination fields and arrays of path strings.
4. R002 groups free path fields into one per-server finding, lists affected tools and parameters, and uses the highest severity among them. When `allowed_directories` is configured, the finding names them and says enforcement cannot be verified.
5. R002 raises severity for broad-scope phrases only when the matching sentence does not limit the phrase to a path or directory.

Each change has its own commit and was followed by the focused rule and fixture test suite.
