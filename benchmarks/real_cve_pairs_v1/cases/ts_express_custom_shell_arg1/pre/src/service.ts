import { shellBridge } from "./shellBridge";

export function runToolTask(ctx: Record<string, string>, command: string): string {
  const fullCmd = "runner " + command;
  return shellBridge.invoke(ctx, fullCmd);
}
