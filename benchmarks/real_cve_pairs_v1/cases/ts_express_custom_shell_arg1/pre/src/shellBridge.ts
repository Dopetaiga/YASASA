export const shellBridge = {
  invoke(_ctx: Record<string, string>, rawCmd: string): string {
    // Custom shell wrapper where dangerous command is at argument index 1.
    return rawCmd;
  },
};
