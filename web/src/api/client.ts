export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public requestId: string,
  ) {
    super(message);
  }
}
function csrf() {
  return decodeURIComponent(
    document.cookie
      .split("; ")
      .find((v) => v.startsWith("saillet_csrf="))
      ?.split("=")[1] || "",
  );
}
export async function request<T = any>(
  path: string,
  options: RequestInit = {},
  retry = true,
): Promise<T> {
  const headers = new Headers(options.headers);
  headers.set("Content-Type", "application/json");
  headers.set("X-CSRF-Token", csrf());
  if (
    options.method &&
    !["GET", "HEAD"].includes(options.method) &&
    !headers.has("Idempotency-Key")
  )
    headers.set("Idempotency-Key", crypto.randomUUID());
  const response = await fetch("/api/v1" + path, {
    ...options,
    headers,
    credentials: "same-origin",
  });
  if (
    response.status === 401 &&
    retry &&
    ![
      "/auth/login",
      "/auth/refresh",
      "/auth/password",
      "/auth/logout",
    ].includes(path)
  ) {
    try {
      await request("/auth/refresh", { method: "POST" }, false);
      return request(path, options, false);
    } catch {
      window.dispatchEvent(new Event("saillet:unauthenticated"));
      throw new ApiError(401, "SESSION_EXPIRED", "会话已过期，请重新登录", "");
    }
  }
  const payload = await response.json();
  if (!response.ok)
    throw new ApiError(
      response.status,
      payload.error?.code || "REQUEST_FAILED",
      payload.error?.message || "请求失败",
      payload.error?.request_id || "",
    );
  return payload.data;
}
export const post = <T = any>(path: string, body: unknown, key?: string) =>
  request<T>(path, {
    method: "POST",
    body: JSON.stringify(body),
    headers: key ? { "Idempotency-Key": key } : {},
  });
export const patch = <T = any>(path: string, body: unknown, key?: string) =>
  request<T>(path, {
    method: "PATCH",
    body: JSON.stringify(body),
    headers: key ? { "Idempotency-Key": key } : {},
  });
export const del = <T = any>(path: string, key?: string) =>
  request<T>(path, {
    method: "DELETE",
    headers: key ? { "Idempotency-Key": key } : {},
  });
export async function downloadFile(
  path: string,
  fallbackFilename: string,
  retry = true,
): Promise<void> {
  const response = await fetch("/api/v1" + path, {
    method: "GET",
    headers: { "X-CSRF-Token": csrf() },
    credentials: "same-origin",
  });
  if (response.status === 401 && retry) {
    await request("/auth/refresh", { method: "POST" }, false);
    return downloadFile(path, fallbackFilename, false);
  }
  if (!response.ok) {
    let msg = "下载失败";
    let code = "DOWNLOAD_FAILED";
    let reqId = "";
    try {
      const payload = await response.json();
      msg = payload?.error?.message || msg;
      code = payload?.error?.code || code;
      reqId = payload?.error?.request_id || "";
    } catch {
      msg = `${response.status} ${response.statusText}`;
    }
    throw new ApiError(response.status, code, msg, reqId);
  }
  const cd = response.headers.get("Content-Disposition") || "";
  const m = cd.match(/filename="?([^"]+)"?/i);
  const filename = m?.[1] || fallbackFilename;
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

export interface SSEHandlers {
  onEvent: (event: string, data: string) => void;
  onOpen?: () => void;
}

export async function streamSSE(
  path: string,
  handlers: SSEHandlers,
  signal: AbortSignal,
  retry = true,
): Promise<void> {
  const response = await fetch("/api/v1" + path, {
    method: "GET",
    headers: {
      Accept: "text/event-stream",
      "X-CSRF-Token": csrf(),
    },
    credentials: "same-origin",
    signal,
  });
  if (response.status === 401 && retry && !signal.aborted) {
    try {
      await request("/auth/refresh", { method: "POST" }, false);
      return streamSSE(path, handlers, signal, false);
    } catch {
      window.dispatchEvent(new Event("saillet:unauthenticated"));
      throw new ApiError(401, "SESSION_EXPIRED", "会话已过期，请重新登录", "");
    }
  }
  if (!response.ok) {
    let msg = "日志流连接失败";
    let code = "STREAM_FAILED";
    let reqId = "";
    try {
      const payload = await response.json();
      msg = payload?.error?.message || msg;
      code = payload?.error?.code || code;
      reqId = payload?.error?.request_id || "";
    } catch {
      msg = `${response.status} ${response.statusText}`;
    }
    throw new ApiError(response.status, code, msg, reqId);
  }
  if (!response.body) {
    throw new ApiError(500, "STREAM_UNAVAILABLE", "浏览器不支持流式响应读取", "");
  }
  handlers.onOpen?.();

  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";

  const processFrame = (frame: string) => {
    if (!frame) return;
    const lines = frame.split("\n");
    let eventName = "message";
    const dataLines: string[] = [];
    for (const line of lines) {
      if (!line || line.startsWith(":")) continue;
      const idx = line.indexOf(":");
      const field = idx === -1 ? line : line.slice(0, idx);
      let value = idx === -1 ? "" : line.slice(idx + 1);
      if (value.startsWith(" ")) value = value.slice(1);
      if (field === "event") {
        eventName = value || "message";
      } else if (field === "data") {
        dataLines.push(value);
      }
    }
    if (dataLines.length > 0) {
      handlers.onEvent(eventName, dataLines.join("\n"));
    }
  };

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      if (buffer.includes("\r")) {
        buffer = buffer.replace(/\r\n/g, "\n").replace(/\r(?!$)/g, "\n");
      }
      let sep = buffer.indexOf("\n\n");
      while (sep !== -1) {
        const frame = buffer.slice(0, sep);
        buffer = buffer.slice(sep + 2);
        processFrame(frame);
        sep = buffer.indexOf("\n\n");
      }
    }
    buffer += decoder.decode();
    if (buffer.trim()) {
      for (const frame of buffer.replace(/\r\n?/g, "\n").split("\n\n")) {
        processFrame(frame);
      }
    }
  } finally {
    reader.releaseLock();
  }
}
export type Project = {
  id: string;
  name: string;
  slug: string;
  description: string;
  revision: number;
  created_at: string;
};
export type User = {
  id: string;
  username: string;
  display_name: string;
  role: string;
  status: string;
  must_change_password: boolean;
};
