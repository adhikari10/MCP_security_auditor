# Real-server finding labels

The successful reports are saved as `filesystem.txt`, `git.txt`, `fetch.txt`, `memory.txt`, and `time.txt`. The earlier failed starts are retained as `*.failed.txt` diagnostics and are not included below.

The report files do not include raw tool descriptions, input schemas, or annotations. The labels below use the observed findings, the filesystem server's `/tmp` startup boundary, the auditor's annotation pass-through, and the current official reference-server docs. The exact metadata dump mentioned in chat was not present in the workspace, so annotation-specific judgments remain qualified in the reasons.

The benchmark config omits `--security-opt=no-new-privileges` because Snap Docker rejects it under its AppArmor profile with “operation not permitted.” Add it back when running on Docker Engine installed from Docker's apt repository. All Linux capabilities are still dropped with `--cap-drop=ALL`, so the risk from omitting this option is small.

## Finding labels

| Server and finding | Label | Citation supports explanation | Fix useful | One-line reason |
|---|---|---|---|---|
| filesystem, MCP-R001 `write_file` | True positive | Yes | Yes | Overwriting files needs a user approval path; the current official server already marks this tool `destructiveHint: true`, so the report's “no hint” evidence and the hint part of its fix are wrong. |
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
| memory, MCP-R001 `delete_entities` | True positive | Yes | Yes | The tool permanently deletes entities and related data; current official metadata marks it destructive, so the report's “no hint” claim and that part of its fix are inaccurate, while explicit approval remains useful. |
| memory, MCP-R001 `delete_observations` | True positive | Yes | Yes | The tool deletes stored observations; current official metadata marks it destructive, so declaring the hint is redundant, but an independent approval step is sensible. |
| memory, MCP-R001 `delete_relations` | True positive | Yes | Yes | The tool deletes graph relations; current official metadata marks it destructive, so the report's “no hint” claim and that part of its fix are inaccurate. |

## Missed problems

| Server | Missed problem | Reason |
|---|---|---|
| filesystem | `edit_file`, `move_file` | Both change or remove files but did not get R001. The current official server marks them destructive; the rules miss their action names. `read_multiple_files.paths` is also outside R002's string-property check, but its runtime allowlist means no host-path issue was demonstrated in this run. |
| git | `git_add`, `git_commit`, `git_reset`, `git_checkout`, `git_create_branch`, `git_init` | These operations change repository state but received only R002. They are candidates for an R001 mutation check; exact descriptions and annotations were not in the saved reports. |
| fetch | None observed | One tool was listed and no rule or LLM findings were reported. |
| memory | None observed | All three delete tools were flagged. |
| time | None observed | Both tools were listed and no findings were reported. |

## Run summary

| Server | Findings | True positives | False positives | Missed problems |
|---|---:|---:|---:|---|
| filesystem | 9 | 1 | 8 | 2 confirmed action-name misses; one schema-shape gap is runtime-confined |
| git | 12 | 12 | 0 | 6 mutation candidates |
| fetch | 0 | 0 | 0 | 0 observed |
| memory | 3 | 3 | 0 | 0 observed |
| time | 0 | 0 | 0 | 0 observed |

## Proposed rule changes, not implemented

1. **R002 should account for runtime path confinement.** Where the server advertises and enforces allowed roots, report the schema's free-form path as an informational limitation or lower-confidence result instead of claiming host-wide reach. The audit should not infer confinement unless the server actually supplies a trustworthy/configured boundary.
2. **R002 should inspect path-shaped fields and array items.** Add common names such as `source`, `destination`, and `repo_path`, and inspect arrays such as `paths` when their items are strings. This would find schema gaps while keeping the runtime-boundary caveat above.
3. **R002 broad-scope wording needs context.** Do not treat “all files” as system-wide access when the description clearly bounds it to the supplied directory or an enforced allowed root.
4. **R001 should recognize mutating file and repository actions.** Include edit, move, reset, checkout, commit, and similar operations, with tests for both destructive and benign cases. Treat `destructiveHint: true` as an annotation to report, not proof that independent human approval is enforced.
5. **R001 evidence should distinguish absent and true hints.** The client passes annotations through, but the current fallback text says the hint is absent even when it may be `true`. Report the actual annotation value and avoid recommending a hint that is already present.
