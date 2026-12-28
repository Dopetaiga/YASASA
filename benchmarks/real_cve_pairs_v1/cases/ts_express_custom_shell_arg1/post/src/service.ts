import { ALLOWED_TASKS } from "./config";
import { shellBridge } from "./shellBridge";

export function runToolTask(ctx: Record<string, string>, taskName: string): string {
  if (!Object.prototype.hasOwnProperty.call(ALLOWED_TASKS, taskName)) {
    throw new Error("Unknown task");
  }
  const fixedCmd = ALLOWED_TASKS[taskName];
  return shellBridge.invoke(ctx, fixedCmd);
}
