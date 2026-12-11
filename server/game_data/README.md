# Local master-data inputs

The public checkout starts the loopback preview with empty game catalogs. The
preview verifies the server transport and account response shape. Original-client
gameplay needs compatible data from a copy you are authorized to use.

Place separately supplied, compatible JSON files in this directory under their expected names:

| Data | Files |
| --- | --- |
| Cards and progression | `card.json`, `card_atk.json`, `card_hp.json`, `card_exp.json`, `card_exp_enh.json` |
| Equipment and sets | `item.json`, `item_stat.json`, `setitem.json`, `set_build_rules.json` |
| Skills | `battle_skill.json`, `battle_skill_new.json`, `battle_skill_normal_catalog.json` |
| Encounters | `monster.json`, `devil_monster.json`, optional `devil_castle_2014_video.json` |
| Optional analysis and rescue data | `summon_and_drop_analysis.json`, `rescue_card_templates.json` |

Campaign data is read separately from `server/campaign_data/`. The
`lands_1_3.schema.json` in that directory describes the expected manifest shape
for a separately supplied `lands_1_3.production.json`.

The build does not download these inputs. The catalog loader checks the shape of
the supplied tables, and the reviewed set rules must match the supplied set
master. A complete manifest and matching original-client configuration are
separate prerequisites. Launch the preview without data to verify the baseline
before supplying your own files.
