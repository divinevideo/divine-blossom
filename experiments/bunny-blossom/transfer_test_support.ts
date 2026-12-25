// Keep both native AbortSignal deadlines and application timers on one virtual clock.
import { mock } from "node:test";

export async function withTransferClock(run: (tick: (ms: number) => void) => Promise<void>) {
  const timeout = AbortSignal.timeout;
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    AbortSignal.timeout = (ms) => {
      const controller = new AbortController();
      setTimeout(() => controller.abort(new DOMException("timeout", "TimeoutError")), ms);
      return controller.signal;
    };
    await run((ms) => mock.timers.tick(ms));
  } finally {
    AbortSignal.timeout = timeout;
    mock.timers.reset();
  }
}
