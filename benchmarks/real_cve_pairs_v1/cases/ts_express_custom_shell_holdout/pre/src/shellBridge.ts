export const shellBridge = {
  invoke(_ctx: Record<string, string>, rawCmd: string): string {
    return rawCmd;
  },
};
