# Examples

Two starting templates for extending the framework. Copy, rename, edit.

- `new_provider_skeleton.py` — a `Provider` subclass with the two methods
  the framework requires (`ping` + `discover_ids`) and comments showing
  where provider-specific logic goes. Move it to
  `apisec/providers/<name>.py` and update `config.yaml`.

- `new_plugin_skeleton.py` — a single BAC plugin file. Drop a renamed
  copy into `apisec/plugins/<provider>/` and edit the `SPEC` block.
- `graphql_plugin_skeleton.py` — a GraphQL authorization review example.
- `api_review_plugin_skeleton.py` — examples for pagination and mass
  assignment assertions.
- `openapi_sample.yaml` — a small local-only spec for exercising passive
  OpenAPI import and baseline diff workflows.

Both files are valid Python (compile-clean) but reference fictitious URLs
and IDs. They will not run as-is — they are templates.

See `../docs/adapting_new_target.md` for the end-to-end walkthrough.
