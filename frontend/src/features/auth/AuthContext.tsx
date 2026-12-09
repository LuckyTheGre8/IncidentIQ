import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { ApiClient, ApiError } from "../../lib/api/client";
import type { MeResponse, MembershipSummary } from "../../lib/api/types";

const TOKEN_KEY = "incidentiq.auth.token";
const ORG_KEY = "incidentiq.auth.org_id";

export type AuthStatus = "loading" | "authenticated" | "unauthenticated";

export interface AuthContextValue {
  status: AuthStatus;
  token: string | null;
  me: MeResponse | null;
  activeOrgId: string | null;
  activeMembership: MembershipSummary | null;
  error: string | null;
  client: ApiClient;
  signIn: (token: string) => Promise<boolean>;
  signOut: () => void;
  selectOrganization: (orgId: string) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function readSessionValue(key: string): string | null {
  try {
    return globalThis.sessionStorage?.getItem(key) ?? null;
  } catch {
    return null;
  }
}

function writeSessionValue(key: string, value: string | null): void {
  try {
    if (!globalThis.sessionStorage) return;
    if (value === null) {
      globalThis.sessionStorage.removeItem(key);
    } else {
      globalThis.sessionStorage.setItem(key, value);
    }
  } catch {
    // Ignore storage errors in restricted contexts.
  }
}

export function AuthProvider({
  children,
  fetchImpl,
}: {
  children: ReactNode;
  fetchImpl?: typeof fetch;
}) {
  const [token, setToken] = useState<string | null>(() => readSessionValue(TOKEN_KEY));
  const [activeOrgId, setActiveOrgId] = useState<string | null>(() =>
    readSessionValue(ORG_KEY)
  );
  const [me, setMe] = useState<MeResponse | null>(null);
  const [status, setStatus] = useState<AuthStatus>(() =>
    readSessionValue(TOKEN_KEY) ? "loading" : "unauthenticated"
  );
  const [error, setError] = useState<string | null>(null);

  const tokenRef = useRef<string | null>(token);
  const orgRef = useRef<string | null>(activeOrgId);
  tokenRef.current = token;
  orgRef.current = activeOrgId;

  const signOut = useCallback(() => {
    tokenRef.current = null;
    orgRef.current = null;
    writeSessionValue(TOKEN_KEY, null);
    writeSessionValue(ORG_KEY, null);
    setToken(null);
    setActiveOrgId(null);
    setMe(null);
    setError(null);
    setStatus("unauthenticated");
  }, []);

  const client = useMemo(
    () =>
      new ApiClient({
        getToken: () => tokenRef.current,
        getOrganizationId: () => orgRef.current,
        onUnauthorized: signOut,
        fetchImpl,
      }),
    [fetchImpl, signOut]
  );

  const resolveSession = useCallback(
    async (candidateToken: string): Promise<boolean> => {
      tokenRef.current = candidateToken;
      setStatus("loading");
      setError(null);
      try {
        const profile = await client.getMe();
        setMe(profile);
        writeSessionValue(TOKEN_KEY, candidateToken);
        setToken(candidateToken);

        const existingOrg = orgRef.current;
        const validExisting = profile.memberships.some(
          (m) => m.organization_id === existingOrg
        );
        const resolvedOrg = validExisting
          ? existingOrg
          : (profile.memberships[0]?.organization_id ?? null);
        orgRef.current = resolvedOrg;
        writeSessionValue(ORG_KEY, resolvedOrg);
        setActiveOrgId(resolvedOrg);
        setStatus("authenticated");
        return true;
      } catch (err) {
        const msg =
          err instanceof ApiError
            ? err.message
            : "Unable to verify session with control plane.";
        signOut();
        setError(msg);
        return false;
      }
    },
    [client, signOut]
  );

  useEffect(() => {
    if (token && !me) {
      void resolveSession(token);
    }
  }, [token, me, resolveSession]);

  const selectOrganization = useCallback((orgId: string) => {
    orgRef.current = orgId;
    writeSessionValue(ORG_KEY, orgId);
    setActiveOrgId(orgId);
  }, []);

  const activeMembership = useMemo(() => {
    if (!me || !activeOrgId) return null;
    return (
      me.memberships.find((m) => m.organization_id === activeOrgId) ?? null
    );
  }, [me, activeOrgId]);

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      token,
      me,
      activeOrgId,
      activeMembership,
      error,
      client,
      signIn: resolveSession,
      signOut,
      selectOrganization,
    }),
    [
      status,
      token,
      me,
      activeOrgId,
      activeMembership,
      error,
      client,
      resolveSession,
      signOut,
      selectOrganization,
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
