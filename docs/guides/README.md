# Guides

Step by step, for a task. Every command is in [commands](../commands.md), and the
[README](../../README.md) has the overview.

- [Changing an env](changing-an-env.md): what a running env takes at once, and what needs a
  recreate.
- [A repository you don't trust](untrusted-repo.md): cloned inside the env, nothing of it run
  before your yes.
- [Several repositories in one env](multi-repo.md): from the command line or a team's
  launchpad.
- [Headless runs](headless.md): `umpio run` for scripts and schedules, up to a pull request.
- [A workflow change](workflow-push.md): commits that change CI, pushed from your machine.
- [Azure](azure.md): `az`, terraform and the SDKs as a managed identity.
- [Cloud APIs](cloud-apis.md): Hetzner, UpCloud, DigitalOcean and Cloudflare.
- [Private package feeds](package-feeds.md): `umpio feed add`.
- [Environment variables](env-vars.md): plain values, secrets the code reads and tokens it
  never sees.
- [Agent settings](agent-settings.md): model and effort, credentials without the prompt,
  commits without AI attribution.
- [Your settings in every env](your-settings.md): shell, git, editors and agents' settings
  from one folder.
- [Model servers](model-servers.md): an agent on Ollama, LM Studio or any compatible server.
- [Servers](servers.md): an API the env's code calls, its token added by the gate.
- [Shares](shares.md): a folder kept live in an env or mounted; an agent's code run against
  data it must not see.
- [Moving an env](moving-envs.md): to the release from a source build, or to another machine.
