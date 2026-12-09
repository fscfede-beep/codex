<!-- coderabbit-ai-generated:v1 -->

# CodeRabbit environment setup

In the [CodeRabbit coding environment](https://app.coderabbit.ai/code/environments)
for this repository, select **Custom** setup and save this command as the Setup script:

```bash
bash .coderabbit/setup.sh
```

Run it from the repository root. Choose Node.js 24 and use a Linux sandbox with
`mise` and the usual native Rust build tools available. The script installs
tools in user space, installs the locked pnpm workspace, and builds and checks
the Rust CLI. It downloads DotSlash using the pinned release URL and checks the
archive before installing it; the GitHub asset API used by mise can fail in
the isolated sandbox.

After the script lands on the branch used to prepare the environment, save the
command and retry preparation from **Setup**. See
[Verify setup](https://docs.coderabbit.ai/verify/setup#prepare-an-environment)
for how to select the prepared environment.

The CLI binary is under `codex-rs/target/debug/` by default. For later tasks
that invoke DotSlash, add `$HOME/.local/bin` to their `PATH`.
