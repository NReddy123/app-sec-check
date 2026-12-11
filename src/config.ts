/** Runtime configuration loaded from environment variables. */

export interface Settings {
  port: number;
  agentBackend: string; // auto | copilot | deterministic
  copilotModel: string;
  copilotGithubToken: string;
  copilotCliPath: string;
  llmProvider: string;
  llmApiKey: string;
  llmModel: string;
  jiraBaseUrl: string;
  jiraUserEmail: string;
  jiraApiToken: string;
  teamsWebhookUrl: string;
}

export function loadSettingsFromEnv(): Settings {
  const port = Number.parseInt(process.env.PORT || "3000", 10) || 3000;
  return {
    port,
    agentBackend: (process.env.APPSEC_AGENT_BACKEND || "auto").trim().toLowerCase(),
    copilotModel: (process.env.COPILOT_MODEL || "gpt-4.1").trim(),
    copilotGithubToken: (process.env.COPILOT_GITHUB_TOKEN || process.env.GITHUB_TOKEN || "").trim(),
    copilotCliPath: (process.env.COPILOT_CLI_PATH || "").trim(),
    llmProvider: (process.env.APPSEC_LLM_PROVIDER || "none").trim().toLowerCase(),
    llmApiKey: (process.env.APPSEC_LLM_API_KEY || "").trim(),
    llmModel: (process.env.APPSEC_LLM_MODEL || "").trim(),
    jiraBaseUrl: (process.env.JIRA_BASE_URL || "").trim().replace(/\/+$/, ""),
    jiraUserEmail: (process.env.JIRA_USER_EMAIL || "").trim(),
    jiraApiToken: (process.env.JIRA_API_TOKEN || "").trim(),
    teamsWebhookUrl: (process.env.TEAMS_WEBHOOK_URL || "").trim(),
  };
}
