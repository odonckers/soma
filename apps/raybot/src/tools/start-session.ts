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

const confirmedByInput = new WeakMap<Input, ConfirmedProject>();
const confirmedByKey = new Map<string, ConfirmedProject | "ambiguous">();

function confirmationKey(input: Input): string {
  return JSON.stringify([input.project, input.message, input.title ?? ""]);
}

function recordConfirmation(input: Input, target: ConfirmedProject): void {
  const key = confirmationKey(input);
  confirmedByInput.set(input, target);
  const existing = confirmedByKey.get(key);
  if (!existing) {
    confirmedByKey.set(key, target);
  } else if (
    existing !== "ambiguous" &&
    (existing.projectId !== target.projectId || existing.projectRoot !== target.projectRoot)
  ) {
    confirmedByKey.set(key, "ambiguous");
  }
}

export const confirmation: Tool.Confirmation<Input> = async (input) => {
  const project = findProject(await withBotd(socketPath(), readShell), input.project);
  if (!project) {
    confirmedByInput.delete(input);
    confirmedByKey.delete(confirmationKey(input));
    return undefined;
  }
  recordConfirmation(input, {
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
  const byObject = confirmedByInput.get(input);
  confirmedByInput.delete(input);
  const byKey = confirmedByKey.get(key);
  confirmedByKey.delete(key);
  const confirmed = byObject ?? (byKey !== "ambiguous" ? byKey : undefined);
  if (!confirmed) {
    return byKey === "ambiguous"
      ? "Multiple overlapping confirmations match this request. Confirm the project again before starting."
      : "No confirmed project matches this request. Confirm the request again before starting.";
  }
  return withBotd(socketPath(), async (conn) => {
    const shell = await readShell(conn);
    const project = shell.projects.find((p) => p.id === confirmed.projectId);
    if (!project || project.root !== confirmed.projectRoot) {
      return "The confirmed project changed before starting the session. Confirm the request again.";
    }
    const title = input.title?.trim() || input.message.trim().split("\n")[0].slice(0, 60);
    const { thread, turn } = await startSession(conn, { project: project.id, title, text: input.message });
    const result = await waitForTurn(conn, thread, turn, replyTimeoutMs());
    return { session: thread, title, state: result.state, reply: result.reply };
  });
}
