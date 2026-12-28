import { shellBridge } from "./shellBridge";

export function generateReport(ctx: Record<string, string>, reportArg: string): string {
  const fullCmd = "report-cli --name " + reportArg;
  return shellBridge.invoke(ctx, fullCmd);
}
