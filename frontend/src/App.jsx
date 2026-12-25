import { Navigate, Route, Routes } from "react-router-dom";
import ConsoleLayout from "./components/ConsoleLayout";
import ConsoleLoginPage from "./pages/console/LoginPage";
import SearchPage from "./pages/console/SearchPage";
import OverviewPage from "./pages/console/OverviewPage";
import IncidentsPage from "./pages/console/IncidentsPage";
import AccessPage from "./pages/console/AccessPage";
import AiPage from "./pages/console/AiPage";
import GraphPage from "./pages/console/GraphPage";
import ClusterPage from "./pages/console/ClusterPage";
import SimulatorPage from "./pages/console/SimulatorPage";
import SiteLoginPage from "./pages/site/SiteLoginPage";
import SitePortalPage from "./pages/site/SitePortalPage";

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Navigate to="/console" replace />} />
      <Route path="/console/login" element={<ConsoleLoginPage />} />
      <Route path="/console" element={<ConsoleLayout />}>
        <Route index element={<OverviewPage />} />
        <Route path="search" element={<SearchPage />} />
        <Route path="incidents" element={<IncidentsPage />} />
        <Route path="access" element={<AccessPage />} />
        <Route path="graph" element={<GraphPage />} />
        <Route path="ai" element={<AiPage />} />
        <Route path="cluster" element={<ClusterPage />} />
        <Route path="sim" element={<SimulatorPage />} />
      </Route>
      <Route path="/site/login" element={<SiteLoginPage />} />
      <Route path="/site" element={<SitePortalPage />} />
      <Route path="*" element={<Navigate to="/console" replace />} />
    </Routes>
  );
}
