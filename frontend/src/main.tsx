// Browser entry point that mounts the application.
import { createRoot } from "react-dom/client";
import App from "./App";
import { startDemoChrome } from "./demo";
if (import.meta.env.VITE_DEMO) startDemoChrome();
createRoot(document.getElementById("root")!).render(<App />);
