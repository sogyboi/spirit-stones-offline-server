# Data and provenance

The repository is the source for the community server and the public tools that accompany it. The [MIT License](../LICENSE) covers project-authored material. The original Spirit Stones game and third-party dependencies retain their own terms.

| Material | Public checkout and workflow |
| --- | --- |
| Original project contributions | Source, documentation, configuration templates, and synthetic examples belong in Git. |
| Synthetic demo data | Used to prove startup and core service behavior without depending on personal records or game assets. Examples should be invented, small, and reproducible. |
| Original game client and content | Supply any authorized compatible APK, graphics, audio, native libraries, or game data locally. Keep provenance records when deciding which data can be redistributed. |
| Reconstructed game data | Review file by file. A hand-authored schema or balancing example and a table copied from a game package have different provenance. Document how included datasets were produced. |
| Accounts, saves, social data, and diagnostics | Keep these in the owner's local state directory or private backups. Use synthetic examples in tests and sanitize reproductions before sharing them. |
| Dependencies | Use package managers or standard build tools as maintained. Preserve upstream licenses and attribution when redistributing any dependency or bundled code. |

## Working with local inputs

Keep supplied files in an explicitly named local directory outside Git. Record which version the test used, how you acquired it, and any expected checksum. Resolve the input locations at build or runtime through configuration. Prefer a clear error when an input is missing so that contributors can distinguish setup errors from protocol problems.

The compatibility loader recognizes the `server/game_data/` layout for local catalog files. Use a private working copy for compatibility experiments, and keep a separate authoritative copy of your inputs. Real compatibility data includes card and item catalogs, card stat tables, set items, battle skills, and a compatible campaign manifest. See the [catalog input reference](../server/game_data/README.md) and [campaign schema](../server/campaign_data/lands_1_3.schema.json) for exact filenames and expected shape. The readiness response reports counts and missing categories. Use a separate client test to check end-to-end compatibility.

When a workflow requires redistributable fixtures, define the smallest example needed by the test and create it independently. Include an explanation of what the data represents and which parts are synthetic. An example must stand on its own without production snapshots, account IDs, device identifiers, or extracted assets.

## Sharing evidence

For screenshots and recordings, review the visible content and file metadata. Crop out player identifiers, private endpoints, filesystem paths, and device details, then review the exported copy. For logs and traces, share a synthetic reproduction where possible and scan the text for personal and operational values. Treat binary packages and archives as evidence that needs its own inspection.
