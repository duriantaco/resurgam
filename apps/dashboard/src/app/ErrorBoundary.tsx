import { Component, type ErrorInfo, type ReactNode } from "react";

interface ErrorBoundaryProps {
  readonly children: ReactNode;
}

interface ErrorBoundaryState {
  readonly error: Error | null;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("Dashboard render failed", error, info.componentStack);
  }

  render() {
    if (this.state.error !== null) {
      return (
        <main className="bootstrap-error">
          <p className="eyebrow">Workbench error</p>
          <h1>This view could not be rendered</h1>
          <p>{this.state.error.message}</p>
          <button className="button" type="button" onClick={() => window.location.reload()}>
            Reload dashboard
          </button>
        </main>
      );
    }
    return this.props.children;
  }
}
