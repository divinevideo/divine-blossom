// Bodies may outlive a fixed fetch deadline. Bound the wait for progress instead.
export async function fetchTransfer(
  fetcher: typeof fetch,
  input: Request | string,
  init: RequestInit,
  timeoutMs: number,
  maxUploadBytes?: number,
): Promise<Response> {
  const deadline = new AbortController();
  const signal = init.signal ? AbortSignal.any([init.signal, deadline.signal]) : deadline.signal;
  signal.throwIfAborted();
  let timer: ReturnType<typeof setTimeout> | undefined;
  function arm() {
    clearTimeout(timer);
    timer = setTimeout(() => {
      deadline.abort(new DOMException("Transfer stalled", "TimeoutError"));
    }, timeoutMs);
  }

  // While awaiting headers the upstream may still be consuming the upload.
  // Each non-empty chunk buys another window; EOF starts a full window for the reply.
  let body = init.body;
  let upload: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let sizeError: RangeError | undefined;
  let stopUploadPromise: Promise<void> | undefined;
  function stopUpload(reason?: unknown): Promise<void> {
    if (stopUploadPromise) return stopUploadPromise;
    if (!upload) return Promise.resolve();
    const reader = upload;
    upload = undefined;
    stopUploadPromise = Promise.resolve()
      .then(() => reader.cancel(reason ?? signal.reason))
      .catch(() => {})
      .finally(() => {
        try {
          reader.releaseLock();
        } catch {
          // Lock may already be released or detached.
        }
      });
    return stopUploadPromise;
  }
  function onUploadAbort() {
    void stopUpload(signal.reason);
  }
  if (body instanceof ReadableStream) {
    upload = body.getReader();
    signal.addEventListener("abort", onUploadAbort, { once: true });
    let sent = 0;
    body = new ReadableStream<Uint8Array>({
      async pull(controller) {
        if (upload) {
          const { done, value } = await upload.read();
          if (upload && !done) {
            sent += value.byteLength;
            if (maxUploadBytes !== undefined && sent > maxUploadBytes) {
              sizeError = new RangeError("body limit");
              await stopUpload(sizeError);
              throw sizeError;
            }
            if (value.byteLength) arm();
            controller.enqueue(value);
            return;
          }
          if (upload) {
            upload.releaseLock();
            upload = undefined;
            arm();
          }
        }
        controller.close();
      },
      cancel(reason) {
        return stopUpload(reason);
      },
    }, { highWaterMark: 0 });
  }

  let response: Response;
  arm();
  try {
    response = await fetcher(input, { ...init, body, signal });
    if (signal.aborted) {
      await response.body?.cancel(signal.reason).catch(() => {});
      signal.throwIfAborted();
    }
  } catch (error) {
    deadline.abort(error);
    // fetch can wrap request stream errors in TypeError. Preserve the 413 signal.
    throw sizeError ?? error;
  } finally {
    // A final reply can arrive before the upstream has drained the request.
    signal.removeEventListener("abort", onUploadAbort);
    await stopUpload();
    clearTimeout(timer);
  }
  if (!response.body) return response;

  const reader = response.body.getReader();
  let stopped = false;
  function stop() {
    stopped = true;
    clearTimeout(timer);
    signal.removeEventListener("abort", abortRead);
  }
  function abortRead() {
    stop();
    reader.cancel(signal.reason).catch(() => {});
  }
  signal.addEventListener("abort", abortRead, { once: true });
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      // Do not time downstream backpressure; only arm while an upstream read is pending.
      try {
        signal.throwIfAborted();
        arm();
        while (!stopped) {
          const { done, value } = await reader.read();
          signal.throwIfAborted();
          if (stopped) return;
          if (done) {
            stop();
            controller.close();
            return;
          }
          if (value.byteLength) {
            controller.enqueue(value);
            return;
          }
        }
      } catch (error) {
        stop();
        controller.error(error);
      } finally {
        clearTimeout(timer);
      }
    },
    cancel(reason) {
      stop();
      return reader.cancel(reason);
    },
  }, { highWaterMark: 0 });
  return new Response(stream, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}
