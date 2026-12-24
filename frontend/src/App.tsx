import { BrowserRouter, Route, Routes } from "react-router-dom";
import { Navbar } from "./components/Navbar";
import { AuthProvider } from "./context/AuthContext";
import { LoginPage, RegisterPage } from "./pages/AuthPages";
import { DashboardPage } from "./pages/DashboardPage";
import { LandingPage } from "./pages/LandingPage";
import { ReceiptDetailPage } from "./pages/ReceiptDetailPage";
import { RegistryPage } from "./pages/RegistryPage";
import { VerifyPage } from "./pages/VerifyPage";

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <div className="min-h-screen flex flex-col bg-stone-50">
          <Navbar />
          <main className="flex-1">
            <Routes>
              <Route path="/" element={<LandingPage />} />
              <Route path="/verify" element={<VerifyPage />} />
              <Route path="/registry" element={<RegistryPage />} />
              <Route path="/login" element={<LoginPage defaultRole="charity" />} />
              <Route path="/register" element={<RegisterPage defaultRole="charity" />} />
              <Route path="/admin/login" element={<LoginPage defaultRole="admin" />} />
              <Route path="/admin/register" element={<RegisterPage defaultRole="admin" />} />
              <Route path="/dashboard" element={<DashboardPage />} />
              <Route path="/receipts/:id" element={<ReceiptDetailPage />} />
            </Routes>
          </main>
          <footer className="no-print border-t border-stone-200 bg-white py-5 text-center text-xs text-stone-500">
            Unforged CR-v1 Receipt Verifier · Native C++17 + libsodium (Ed25519 / RFC 8032)
          </footer>
        </div>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
