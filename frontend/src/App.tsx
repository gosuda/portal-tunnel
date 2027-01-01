import { Suspense, lazy, type JSX } from "react";
import { ServerList } from "@/pages/ServerList";
import { ROUTE_PATHS } from "@/lib/apiPaths";
import { Route, Routes } from "react-router-dom";

const ServerDetail = lazy(() =>
  import("@/pages/ServerDetail").then((m) => ({ default: m.ServerDetail }))
);
const Admin = lazy(() =>
  import("@/pages/Admin").then((m) => ({ default: m.Admin }))
);

function App(): JSX.Element {
  return (
    <Suspense fallback={null}>
      <Routes>
        <Route path={ROUTE_PATHS.home} element={<ServerList />} />
        <Route path={ROUTE_PATHS.serverDetail} element={<ServerDetail />} />
        <Route path={ROUTE_PATHS.admin} element={<Admin />} />
      </Routes>
    </Suspense>
  );
}

export default App;
