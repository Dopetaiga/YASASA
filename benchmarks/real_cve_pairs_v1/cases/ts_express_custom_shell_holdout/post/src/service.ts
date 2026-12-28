import { ALLOWED_REPORTS } from "./config";
import { shellBridge } from "./shellBridge";

export function generateReport(ctx: Record<string, string>, preset: string): string {
  if (!Object.prototype.hasOwnProperty.call(ALLOWED_REPORTS, preset)) {
    throw new Error("Unknown report preset");
  }
  const fixedCmd = ALLOWED_REPORTS[preset];
  return shellBridge.invoke(ctx, fixedCmd);
}
