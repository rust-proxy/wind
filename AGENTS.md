Preserve unrelated edits and compatibility unless the user requests a change.
Use synthetic data. Never expose secrets or weaken TLS, authentication or proof obligations.
Ask before commits, releases, deployments, live services or load tests.
Only Cargo packages whose `package.name` starts with `wind` (including `wind` itself) must publish through Wind's `v*` tag CI. Never publish those packages locally.
Other packages such as `buffer-lake` may be published independently with `cargo publish -p <name> --locked --registry crates-io` when explicitly requested.
