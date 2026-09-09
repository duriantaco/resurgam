import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { resolveLaunchToken } from "./api/auth";
import { createApiClient } from "./api/client";
import { ApiProvider } from "./api/context";
import { ErrorBoundary } from "./app/ErrorBoundary";
import { resolveCaseSlug } from "./app/routes";
import "./styles/index.css";

const rootElement = document.getElementById("root");
if (rootElement === null) {
  throw new Error("Dashboard root element is missing");
}

const token = resolveLaunchToken();
const caseSlug = resolveCaseSlug(window.location.search);
const root = createRoot(rootElement);

if (token === null || caseSlug === null) {
  root.render(
    <StrictMode>
      <main className="bootstrap-error">
        <p className="eyebrow">Launch required</p>
        <h1>Open the workbench from Resurgam</h1>
        <p>
          Start a software review with <code>resurgam dashboard --new-case NAME</code>, or reopen
          one with <code>resurgam dashboard --case CASE</code>. Use the launch link printed by the
          command.
        </p>
      </main>
    </StrictMode>,
  );
} else {
  const client = createApiClient({ token, caseSlug });
  root.render(
    <StrictMode>
      <ErrorBoundary>
        <ApiProvider client={client}>
          <App caseSlug={caseSlug} />
        </ApiProvider>
      </ErrorBoundary>
    </StrictMode>,
  );
}
