import { Navigate, Route, Routes } from "react-router-dom";
import { FindingsPage } from "./pages/FindingsPage";
import { LoginPage } from "./pages/LoginPage";
import { Shell } from "./components/Shell";

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<Shell />}>
        <Route path="/" element={<Navigate to="/findings" replace />} />
        <Route path="/findings" element={<FindingsPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/findings" replace />} />
    </Routes>
  );
}
