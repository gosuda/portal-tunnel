import { Ssgoi, SsgoiLayoutBoundary } from "@ssgoi/react";
import { fade } from "@ssgoi/react/view-transitions";
import ReactDOM from "react-dom/client";
import { BrowserRouter, useLocation } from "react-router-dom";
import { ThemeProvider } from "@/components/ThemeProvider";
import App from "./App.tsx";
import "./index.css";

const framework = { useRoute: useLocation };
const config = { transitions: [{ from: "/**", to: "/**", transition: fade() }] };

ReactDOM.createRoot(document.getElementById("root")!).render(
  <ThemeProvider>
    <BrowserRouter>
      <Ssgoi config={config} framework={framework}>
        <div style={{ position: "relative", minHeight: "100vh" }}>
          <SsgoiLayoutBoundary>
            <App />
          </SsgoiLayoutBoundary>
        </div>
      </Ssgoi>
    </BrowserRouter>
  </ThemeProvider>
);
