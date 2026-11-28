# TDN public explorers

The website serves the theory hierarchy at <https://hongyuhe.github.io/tdn/hierarchy/> and the role ontology at <https://hongyuhe.github.io/tdn/ontology/>. Both pages contain their own styles, scripts, data, and diagrams. They use no website theme assets and require no browser-side requests to load their content.

## Update the pages

Run from the TDN repository root with the project's Lean toolchain, Python 3, and Graphviz installed:

```sh
python3 scripts/publication/build.py
```

The command builds Lean, refreshes application signatures and proof-trust records from compiled declarations, refreshes the model catalog, exports dependencies from compiled declarations, rebuilds the hierarchy and ontology, and refreshes their publication copies under `public/`. The hierarchy's interface files and generator are maintained in `scripts/publication/hierarchy/` and `scripts/publication/build_hierarchy.py`. Local review pages remain under `.lavish/`. `THEORY_VERSION` records the current theory version; publication validation checks each page title against that value.

Each generator also refreshes its own public copy when run separately:

```sh
python3 scripts/publication/build_hierarchy.py --render-only
python3 scripts/preprocess/preprocess_csfc_ontology.py
python3 scripts/publication/export_pages.py --check
```

Use `--render-only` after interface-only changes with unchanged hierarchy data. Changes to Lean declarations require the complete build. Changes to the ontology's Lean mappings require reviewing the pinned source hashes in `data/extraction/roles/ontology_theory.json` before rebuilding.

With the user's permission, commit the changed source files and `public/`, then push TDN's `main` branch. TDN's **Check and publish explorers** workflow validates the publication and updates the two pages in the website repository. That commit triggers the website's normal Pages build. An unchanged publication at the same TDN revision makes no website commit. A changed revision refreshes the GitHub links, including after a history rewrite.

An explorer update is complete when the source templates, generated local page, public export, committed code, and deployed website agree. Both page titles and headers use **TDN v3.5**. After publishing, verify that `/tdn/source.json` records the intended TDN commit and that the live pages match the recorded page hashes. Pull the website checkout forward after an automatic publication so its local copies also match. Report any failed publication or deployment as unfinished work.

The workflow uses a dedicated SSH deploy key with access only to the website repository. GitHub stores the private key in TDN's `TDN_WEBSITE_DEPLOY_KEY` Actions secret. The workflow writes only the two explorer pages and `tdn/source.json`. All automatic commits use Hongyu Hè as their sole author. Pull-request checks never receive the key or publish pages. A manual run of the TDN workflow can retry a failed publication.

The publication workflow uses one exact TDN commit and validates the page and source hashes before installing either page. It replaces the revision placeholder in each GitHub link with that commit's full ID. The pages therefore link to the same code revision used to generate their line numbers. A failed validation leaves the previously deployed site in place.

## Retained publication inputs

`specs/proof_scope.json` selects the ten proof targets. `data/publication/v3.5/` retains all ten accepted proof groups and their earlier source-review records. Its `applications.json` contains signatures exported from the current Lean build; `refactor_validation.json` records the rechecked proof dependencies and native decisions. The original independent-review digests remain in the clause map, so a changed mapping stays visible as changed until another source review. Its RG-008 record distinguishes the affirmative baseline result from the shared deployment’s physical-separation failure. The [v3.3 verdict](../../data/publication/v3.3/verdict.json) records the November 11 review. The hierarchy opens on the selected targets. The role ontology lists the applicable targets first and lets readers include other catalog requirements. The map generator refreshes the links in `specs/requirement_formalizations.md` during a complete build. The same command builds the [clause guide](../../specs/requirement_clauses.md) and the current review paragraph in [theory scope](../../docs/theory_scope.md). It verifies the source PDF, every selected passage ID, the named Lean conditions and the referenced evidence fields. A digest in [the reviewed map](../../specs/requirement_clause_map.json) binds each group to the interpretations, passages and definitions inspected together. If a mapped meaning changes, the guide marks the group for another source review.

`public/manifest.json` records each HTML file's hash and the source hashes checked before deployment. The website writes `/tdn/source.json` with the installed TDN commit and the publication hash. Each page's code links point to GitHub; local review pages retain VS Code links.

For a local website preview, install the current publication into the website checkout:

```sh
python3 scripts/publication/export_pages.py --install /Users/hongyu/Projects/hongyuhe.github.io/tdn --revision FULL_TDN_COMMIT_ID
```

Pass the actual website path if it is elsewhere. The install command only writes `hierarchy/index.html`, `ontology/index.html`, and `source.json` inside the requested destination. The website stores the standalone copies delivered by the TDN workflow. Its existing Pages build deploys those files without adding a layout or shared CSS.
