import type {
  AlertEvent,
  ApiErrorBody,
  Deployment,
  EvidenceItem,
  Incident,
  IncidentDetailResponse,
  Investigation,
  ItemsResponse,
  MeResponse,
  Postmortem,
  ReliabilityReport,
  Service,
  TimelineEvent,
  TopologyGraph,
} from "./types";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId?: string;

  constructor(status: number, code: string, message: string, requestId?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }

  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }
}

export interface ApiClientOptions {
  baseUrl?: string;
  getToken: () => string | null;
  getOrganizationId: () => string | null;
  onUnauthorized?: () => void;
  fetchImpl?: typeof fetch;
}

export class ApiClient {
  private readonly baseUrl: string;
  private readonly getToken: () => string | null;
  private readonly getOrganizationId: () => string | null;
  private readonly onUnauthorized?: () => void;
  private readonly fetchFn: typeof fetch;

  constructor(opts: ApiClientOptions) {
    this.baseUrl = (opts.baseUrl ?? "").replace(/\/+$/, "");
    this.getToken = opts.getToken;
    this.getOrganizationId = opts.getOrganizationId;
    this.onUnauthorized = opts.onUnauthorized;
    this.fetchFn = opts.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  private async request<T>(
    path: string,
    init: RequestInit = {},
    requireOrg = true
  ): Promise<T> {
    const headers = new Headers(init.headers);
    headers.set("Accept", "application/json");
    if (init.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    const token = this.getToken();
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }

    if (requireOrg) {
      const orgId = this.getOrganizationId();
      if (orgId) {
        headers.set("X-Organization-ID", orgId);
      }
    }

    let response: Response;
    try {
      response = await this.fetchFn(`${this.baseUrl}${path}`, {
        ...init,
        headers,
      });
    } catch (err) {
      throw new ApiError(
        0,
        "network_error",
        err instanceof Error ? err.message : "Network request failed"
      );
    }

    const text = await response.text();
    let parsed: unknown = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = null;
      }
    }

    if (!response.ok) {
      const errBody = parsed as Partial<ApiErrorBody> | null;
      const code = errBody?.error?.code ?? `http_${response.status}`;
      const msg =
        errBody?.error?.message ??
        (response.status === 403
          ? "You do not have permission to perform this action."
          : response.status === 401
            ? "Authentication is required or your session expired."
            : `Request failed with status ${response.status}`);
      const reqId = errBody?.error?.request_id;

      if (response.status === 401 && this.onUnauthorized) {
        this.onUnauthorized();
      }
      throw new ApiError(response.status, code, msg, reqId);
    }

    return parsed as T;
  }

  getMe(): Promise<MeResponse> {
    return this.request<MeResponse>("/api/v1/me", { method: "GET" }, false);
  }

  listIncidents(): Promise<ItemsResponse<Incident>> {
    return this.request<ItemsResponse<Incident>>("/api/v1/incidents");
  }

  getIncident(incidentId: string): Promise<IncidentDetailResponse> {
    return this.request<IncidentDetailResponse>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}`
    );
  }

  listIncidentTimeline(incidentId: string): Promise<ItemsResponse<TimelineEvent>> {
    return this.request<ItemsResponse<TimelineEvent>>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/timeline`
    );
  }

  addIncidentComment(incidentId: string, comment: string): Promise<TimelineEvent> {
    return this.request<TimelineEvent>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/timeline`,
      { method: "POST", body: JSON.stringify({ comment }) }
    );
  }

  transitionIncident(
    incidentId: string,
    action: "acknowledge" | "investigate" | "resolve" | "reopen" | "close",
    note?: string
  ): Promise<Incident> {
    return this.request<Incident>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/${action}`,
      { method: "POST", body: JSON.stringify(note ? { note } : {}) }
    );
  }

  correlateIncident(incidentId: string): Promise<ItemsResponse<unknown>> {
    return this.request<ItemsResponse<unknown>>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/correlate`,
      { method: "POST", body: JSON.stringify({}) }
    );
  }

  collectIncidentEvidence(incidentId: string): Promise<unknown> {
    return this.request<unknown>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/evidence`,
      { method: "POST", body: JSON.stringify({}) }
    );
  }

  listServices(): Promise<ItemsResponse<Service>> {
    return this.request<ItemsResponse<Service>>("/api/v1/services");
  }

  listAlerts(): Promise<ItemsResponse<AlertEvent>> {
    return this.request<ItemsResponse<AlertEvent>>("/api/v1/alerts");
  }

  listDeployments(): Promise<ItemsResponse<Deployment>> {
    return this.request<ItemsResponse<Deployment>>("/api/v1/deployments");
  }

  getTopology(): Promise<TopologyGraph> {
    return this.request<TopologyGraph>("/api/v1/topology");
  }

  listIncidentEvidence(incidentId: string): Promise<ItemsResponse<EvidenceItem>> {
    return this.request<ItemsResponse<EvidenceItem>>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/evidence`
    );
  }

  listInvestigations(incidentId: string): Promise<ItemsResponse<Investigation>> {
    return this.request<ItemsResponse<Investigation>>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/investigations`
    );
  }

  runInvestigation(incidentId: string): Promise<Investigation> {
    return this.request<Investigation>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/investigations`,
      { method: "POST", body: JSON.stringify({}) }
    );
  }

  listPostmortems(incidentId: string): Promise<ItemsResponse<Postmortem>> {
    return this.request<ItemsResponse<Postmortem>>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/postmortems`
    );
  }

  draftPostmortem(incidentId: string): Promise<Postmortem> {
    return this.request<Postmortem>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/postmortems/draft`,
      { method: "POST", body: JSON.stringify({}) }
    );
  }

  getReliabilityReport(windowDays = 30): Promise<ReliabilityReport> {
    return this.request<ReliabilityReport>(
      `/api/v1/analytics/reliability?window_days=${encodeURIComponent(String(windowDays))}`
    );
  }
}
