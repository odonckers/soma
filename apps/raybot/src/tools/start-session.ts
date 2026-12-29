import type { Tool } from "@raycast/api";
import { readShell, startSession, waitForTurn, withBotd } from "../botd.ts";
import { replyTimeoutMs, socketPath } from "../live.ts";
import { findProject } from "../shell.ts";

type Input = {
  /** The project to work in: its title as botd lists it, or its folder path. */
  project: string;
  /** The first message: everything the agent needs to start. */
  message: string;
  /** A short title for the session. Defaults to the start of the message. */
  title?: string;
};

type ConfirmedProject = {
  projectId: string;
  projectRoot: string;
};

const confirmedProjects = new Map<string, ConfirmedProject>();

function confirmationKey(input: Input): string {
  return JSON.stringify([input.project, input.message, input.title ?? ""]);
}

export const confirmation: Tool.Confirmation<Input> = async (input) => {
  const project = findProject(await withBotd(socketPath(), readShell), input.project);
  if (!project) {
    confirmedProjects.delete(confirmationKey(input));
    return undefined;
  }
  confirmedProjects.set(confirmationKey(input), {
    projectId: project.id,
    projectRoot: project.root,
  });
  return {
    message: "Start a botd session? Its agent can read and change files in the project.",
    info: [
      { name: "Project", value: `${project.title} (${project.root})` },
      { name: "Message", value: input.message },
    ],
  };
};

/** Starts a session in a project and waits for its first reply. */
export default async function tool(input: Input) {
  const key = confirmationKey(input);
  const confirmed = confirmedProjects.get(key);
  confirmedProjects.delete(key);
  return withBotd(socketPath(), async (conn) => {
    const shell = await readShell(conn);
    let projectId: string;
    if (confirmed) {
      const project = shell.projects.find((p) => p.id === confirmed.projectId);
      if (!project || project.root !== confirmed.projectRoot) {
        return "The confirmed project changed before starting the session. Confirm the request again.";
      }
      projectId = project.id;
    } else {
      const project = findProject(shell, input.project);
      if (!project) {
        return `No one botd project has the folder, title or folder name "${input.project}". Its projects are: ${shell.projects.map((p) => `${p.title} (${p.root})`).join(", ") || "none"}.`;
      }
      projectId = project.id;
    }
    const title = input.title?.trim() || input.message.trim().split("\n")[0].slice(0, 60);
    const { thread, turn } = await startSession(conn, { project: projectId, title, text: input.message });
    const result = await waitForTurn(conn, thread, turn, replyTimeoutMs());
    return { session: thread, title, state: result.state, reply: result.reply };
  });
}
