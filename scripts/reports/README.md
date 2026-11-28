# Abstraction report maintenance

`lavish/tdn_abstractions.html` contains the report text, diagrams and interactive state explorer. Keep the state and operation descriptions aligned with the Lean definitions when editing the report.

After a successful `lake build`, refresh the embedded Lean excerpts and VS Code line links, then validate the report:

```sh
python3 scripts/reports/refresh_abstraction_sources.py
python3 scripts/reports/audit_abstractions.py
```

The refresher reads declaration locations from compiled Lean metadata. The audit checks source excerpts, editor destinations, diagram references, document anchors and JavaScript syntax. Inspect the report in a desktop browser after changing its layout or interactions.

The public hierarchy and ontology have a separate build described in `scripts/publication/README.md`.

## Visual transition-system report

`lavish/tdn_transition_systems.html` is a separate, diagram-first report. Its source content is in `transition_systems/data.py`, and its layout and interactions are in `transition_systems/template.html`.

After compiling any changed Lean definitions, rebuild the report and check its source references:

```sh
python3 scripts/reports/build_transition_systems.py
python3 scripts/reports/audit_transition_systems.py
```

The builder refreshes implementation locations from Lean declaration metadata before replacing the generated page. The report contains 25 system views, five device-operation diagrams, and seven relationship maps. State boxes show either processing-stage groups, constructor forms, or symbolic before/after states; the diagrams do not enumerate every possible packet value.

`transition_systems/browser_audit.js` can be passed to Playwright CLI's `run-code` after opening the current Lavish artifact URL. The audit clicks every transition and relationship, checks editor destinations, exercises state-origin controls, and checks desktop layout bounds. Inspect screenshots after changing the diagram layout. The report is self-contained and also opens directly from disk.
