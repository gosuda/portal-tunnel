import { Suspense, lazy, type JSX } from "react";
import { ServerDetail } from "@/pages/ServerDetail";
import { ServerList } from "@/pages/ServerList";
import { ROUTE_PATHS } from "@/lib/apiPaths";
import { Route, Routes } from "react-router-dom";

function AdminLoadError() {
  return <p role="alert">Unable to load admin. <a href={ROUTE_PATHS.admin}>Retry</a></p>;
}

const Admin = lazy(async () => {
  const entryKey = window.history.state?.key;
  try {
    const page = await import("@/pages/Admin");
    return { default: page.Admin };
  } catch {
    // A new relay binary may no longer serve this build's hashed chunk.
    if (window.history.state?.key === entryKey && !window.history.state?.adminReloaded) {
      window.history.replaceState({ ...window.history.state, adminReloaded: true }, "");
      window.location.reload();
    }
    return { default: AdminLoadError };
  }
});

function App(): JSX.Element {
  return (
    <Routes>
      <Route path={ROUTE_PATHS.home} element={<ServerList />} />
      <Route path={ROUTE_PATHS.serverDetail} element={<ServerDetail />} />
      <Route
        path={ROUTE_PATHS.admin}
        element={<Suspense fallback={null}><Admin /></Suspense>}
      />
    </Routes>
  );
}

export default App;
