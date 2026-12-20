// Use the same engine as the CLI without installing its unused npm publisher.
import release, { getLogger, resolveConfig, resolveEnvCi } from "@semantic-release/core";

const { env, stdout, stderr } = process;
const cwd = process.cwd();
const logger = getLogger({ stdout, stderr });
const envCi = resolveEnvCi({ cwd, env });
const context = { cwd, env, stdout, stderr, logger, envCi };
const { options, plugins } = await resolveConfig(context, {}, { buildPlugins: true });

const masterPush =
  env.GITHUB_ACTIONS === "true" &&
  env.GITHUB_EVENT_NAME === "push" &&
  env.GITHUB_REF === "refs/heads/master";

if (!masterPush || process.argv.length > 2) {
  logger.log("Release configuration loaded. Publishing requires a master push in Actions with no arguments.");
} else {
  try {
    await release({ context: { ...context, options }, plugins });
  } catch {
    // Core already logged the error with secrets redacted.
    process.exitCode = 1;
  }
}
