import { useEffect, useRef, useState } from "react";
import { ApiError } from "../../api/client";
import { useApi } from "../../api/context";
import type {
  ArtifactRecord,
  ReviewOutcome,
  UploadedArtifact,
  WorkflowAction,
  WorkflowJob,
  WorkflowJobStatus,
  WorkflowResponse,
} from "../../api/types";
import type { ReviewGoal, ViewKey, WorkflowStep } from "../../app/routes";
import { PageHeader } from "../../components/PageHeader";

const DEFAULT_UPLOAD_LIMIT = 32 * 1024 * 1024;
const POLL_INTERVAL_MS = 2_000;
const MAX_POLLS = 150;

const GOALS: readonly { value: ReviewGoal; title: string; description: string }[] = [
  {
    value: "understand",
    title: "Understand this software",
    description: "Identify a file and explore what its contents can tell you.",
  },
  {
    value: "compare",
    title: "Review version changes",
    description: "Compare two inspected files to see what changed between releases.",
  },
  {
    value: "review",
    title: "Review a finding",
    description: "Read the evidence, record your assessment, and flag follow-up work.",
  },
];

const JOB_LABELS: Record<WorkflowJobStatus, string> = {
  queued: "Waiting to start",
  running: "Checking file",
  complete: "Results ready",
  failed: "Check could not finish",
  cancelled: "Cancelled before starting",
  interrupted: "Check interrupted",
};

const JOB_ACTION_LABELS: Record<WorkflowAction, string> = {
  analyse: "Software inspection",
  decompose: "Archive inspection",
  compare: "Version comparison",
};

export interface WorkflowViewProps {
  readonly caseSlug: string;
  readonly artifacts: readonly ArtifactRecord[];
  readonly selectedArtifactId: string | null;
  readonly onSelectArtifact: (id: string) => void;
  readonly onNavigate: (view: ViewKey) => void;
  readonly onRefresh: () => void;
  readonly goal?: ReviewGoal;
  readonly onGoalChange?: (goal: ReviewGoal) => void;
  readonly requestedStep?: WorkflowStep | null;
}

function isActive(job: Pick<WorkflowJob, "status">): boolean {
  return job.status === "queued" || job.status === "running";
}

function friendlyError(error: unknown, fallback: string): string {
  if (!(error instanceof ApiError)) return fallback;
  if (error.status === 401 || error.status === 403) {
    return "This dashboard session cannot make changes. Reopen the dashboard from your local case.";
  }
  if (error.code === "workflow_disabled") {
    return "Changes are unavailable in this dashboard. Open the local case dashboard to add files and save reviews.";
  }
  if (error.code === "upload_too_large")
    return "This file exceeds the upload limit. Choose a smaller file.";
  if (error.code === "invalid_file_name")
    return "This file name cannot be used. Rename the file and try again.";
  if (error.code === "workflow_busy")
    return "A check is already running or the queue changed. Refresh the status and try again.";
  if (error.code === "workflow_limit")
    return "This case has reached a workflow limit. Finish queued work or use another case.";
  if (error.code === "artifact_not_found")
    return "This file is no longer available in the case. Refresh the file list.";
  return fallback;
}

export function WorkflowView({
  caseSlug,
  artifacts,
  selectedArtifactId,
  onSelectArtifact,
  onNavigate,
  onRefresh,
  goal: controlledGoal,
  onGoalChange,
  requestedStep = null,
}: WorkflowViewProps) {
  const client = useApi();
  const [localGoal, setLocalGoal] = useState<ReviewGoal>("understand");
  const goal = controlledGoal ?? localGoal;
  const [workflow, setWorkflow] = useState<WorkflowResponse | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [paused, setPaused] = useState(false);
  const [revision, setRevision] = useState(0);
  const [file, setFile] = useState<File | null>(null);
  const [uploaded, setUploaded] = useState<UploadedArtifact | null>(null);
  const [working, setWorking] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [outcome, setOutcome] = useState<ReviewOutcome>("reviewed");
  const [candidateArtifactId, setCandidateArtifactId] = useState("");
  const mutationController = useRef<AbortController | null>(null);
  const mutationPending = useRef(false);
  const refreshCallback = useRef(onRefresh);
  const selection = useRef(selectedArtifactId);
  const knownJobs = useRef(new Map<string, WorkflowJobStatus>());
  const fileInput = useRef<HTMLInputElement>(null);
  const checksHeading = useRef<HTMLHeadingElement>(null);
  const notesHeading = useRef<HTMLHeadingElement>(null);
  const focusedStep = useRef<string | null>(null);

  useEffect(() => {
    if (requestedStep === null) {
      focusedStep.current = null;
      return;
    }
    if (workflow === null || loadError !== null || selectedArtifactId === null) return;
    const requestKey = `${caseSlug}:${selectedArtifactId}:${requestedStep}`;
    if (focusedStep.current === requestKey) return;
    const heading = requestedStep === "notes" ? notesHeading.current : checksHeading.current;
    if (heading === null) return;
    focusedStep.current = requestKey;
    heading.scrollIntoView?.({ block: "start", behavior: "auto" });
    heading.focus({ preventScroll: true });
  }, [caseSlug, selectedArtifactId, requestedStep, workflow, loadError]);

  useEffect(() => {
    refreshCallback.current = onRefresh;
  }, [onRefresh]);

  useEffect(() => {
    selection.current = selectedArtifactId;
    setNote("");
    setOutcome("reviewed");
    setNotice(null);
    setActionError(null);
  }, [selectedArtifactId]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: Reset mutations when the case or authenticated client changes.
  useEffect(() => {
    const controller = new AbortController();
    mutationController.current = controller;
    mutationPending.current = false;
    setWorking(null);
    setUploaded(null);
    setCandidateArtifactId("");
    setFile(null);
    setWorkflow(null);
    knownJobs.current.clear();
    return () => controller.abort();
  }, [client, caseSlug]);

  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let polls = 0;
    setPaused(false);
    setLoadError(null);

    async function refresh() {
      try {
        const result = await client.getWorkflow(controller.signal);
        if (controller.signal.aborted) return;
        const completed = result.jobs.some((job) => {
          const previous = knownJobs.current.get(job.id);
          return (previous === "queued" || previous === "running") && !isActive(job);
        });
        for (const job of result.jobs) knownJobs.current.set(job.id, job.status);
        setWorkflow(result);
        setLoadError(null);
        if (completed) refreshCallback.current();
        if (result.jobs.some(isActive)) {
          if (polls >= MAX_POLLS) {
            setPaused(true);
          } else {
            polls += 1;
            timer = setTimeout(() => void refresh(), POLL_INTERVAL_MS);
          }
        }
      } catch (error) {
        if (!controller.signal.aborted) {
          setLoadError(
            friendlyError(error, "Could not load the latest check status. Refresh to reconnect."),
          );
        }
      }
    }
    void refresh();
    return () => {
      controller.abort(`workflow:${caseSlug}:${revision}`);
      clearTimeout(timer);
    };
  }, [client, caseSlug, revision]);

  async function mutate<T>(
    label: string,
    request: (signal: AbortSignal) => Promise<T>,
    success: (result: T) => void,
    failure: string,
  ) {
    const controller = mutationController.current;
    if (!controller || controller.signal.aborted || mutationPending.current) return;
    mutationPending.current = true;
    setWorking(label);
    setActionError(null);
    setNotice(null);
    try {
      const result = await request(controller.signal);
      if (!controller.signal.aborted) success(result);
    } catch (error) {
      if (!controller.signal.aborted) setActionError(friendlyError(error, failure));
    } finally {
      if (!controller.signal.aborted) {
        mutationPending.current = false;
        setWorking(null);
      }
    }
  }

  const uploadLimit = workflow?.max_upload_bytes ?? DEFAULT_UPLOAD_LIMIT;
  const uploadLimitLabel = `${Math.floor(uploadLimit / (1024 * 1024))} MiB`;
  const writable = workflow?.enabled === true && loadError === null;
  const available = writable && working === null;
  const selectedArtifact = artifacts.find((artifact) => artifact.id === selectedArtifactId);
  const selectedUpload = uploaded?.artifact_id === selectedArtifactId ? uploaded : null;
  const selectedName = selectedArtifact?.label ?? selectedUpload?.name ?? "Selected file";
  const jobs =
    workflow?.jobs.filter(
      (job) =>
        job.artifact_id === selectedArtifactId || job.candidate_artifact_id === selectedArtifactId,
    ) ?? [];
  const activeJob = jobs.some(isActive);
  const candidateOptions = artifacts.filter((artifact) => artifact.id !== selectedArtifactId);
  const candidateIsAvailable =
    candidateArtifactId !== selectedArtifactId &&
    (candidateOptions.some((artifact) => artifact.id === candidateArtifactId) ||
      uploaded?.artifact_id === candidateArtifactId);
  const activeCandidateJob =
    workflow?.jobs.some(
      (job) =>
        isActive(job) &&
        (job.artifact_id === candidateArtifactId ||
          job.candidate_artifact_id === candidateArtifactId),
    ) ?? false;
  const reviews =
    workflow?.reviews.filter((review) => review.artifact_id === selectedArtifactId) ?? [];

  function updateJob(job: WorkflowJob) {
    knownJobs.current.set(job.id, job.status);
    setWorkflow((current) =>
      current
        ? {
            ...current,
            jobs: [job, ...current.jobs.filter((item) => item.id !== job.id)],
          }
        : current,
    );
    setRevision((value) => value + 1);
    if (job.status === "complete") refreshCallback.current();
  }

  function startJob(action: Exclude<WorkflowAction, "compare">) {
    if (!selectedArtifactId) return;
    void mutate(
      "starting",
      (signal) => client.startAnalysisJob(selectedArtifactId, action, signal),
      updateJob,
      "The check could not be started. Refresh the status before trying again.",
    );
  }

  function startComparison(baselineId: string, candidateId: string) {
    if (baselineId === candidateId) return;
    void mutate(
      "comparing",
      (signal) => client.startComparisonJob(baselineId, candidateId, signal),
      updateJob,
      "The comparison could not be started. Your file selections are unchanged; refresh the status and try again.",
    );
  }

  function retryJob(job: WorkflowJob) {
    if (job.action === "compare") {
      if (job.candidate_artifact_id) startComparison(job.artifact_id, job.candidate_artifact_id);
    } else {
      startJob(job.action);
    }
  }

  return (
    <div className="view-stack workflow-view">
      <PageHeader
        eyebrow="Guided review"
        title="Start with a question"
        description="Choose what you want to learn, select your software, and work through its evidence at your own pace."
      />

      <fieldset className="workflow-goals">
        <legend>1. What would you like to learn?</legend>
        <div className="workflow-goals__options">
          {GOALS.map((option) => (
            <label
              key={option.value}
              className={`workflow-goal${goal === option.value ? " workflow-goal--selected" : ""}`}
            >
              <input
                type="radio"
                name="review-goal"
                value={option.value}
                checked={goal === option.value}
                onChange={() => {
                  setLocalGoal(option.value);
                  onGoalChange?.(option.value);
                }}
              />
              <span>
                <strong>{option.title}</strong>
                <span>{option.description}</span>
              </span>
            </label>
          ))}
        </div>
      </fieldset>

      {loadError ? (
        <div className="workflow-feedback" role="alert">
          <p>{loadError}</p>
          <button
            type="button"
            className="button button--secondary"
            onClick={() => setRevision((value) => value + 1)}
          >
            Refresh status
          </button>
        </div>
      ) : null}
      {workflow === null && loadError === null ? (
        <p role="status" className="muted-copy">
          Loading local review tools…
        </p>
      ) : null}
      {workflow?.enabled === false ? (
        <p className="workflow-feedback">
          This dashboard shows saved results. Open a local case dashboard to add files, run checks,
          and save notes.
        </p>
      ) : null}
      {actionError ? (
        <p className="workflow-feedback" role="alert">
          {actionError}
        </p>
      ) : null}
      {notice ? (
        <p className="workflow-feedback" role="status">
          {notice}
        </p>
      ) : null}

      <section className="panel workflow-step" aria-labelledby="workflow-file-title">
        <h2 id="workflow-file-title">2. Choose your software</h2>
        {goal === "compare" ? (
          <p>The selected file is your comparison baseline, usually the earlier version.</p>
        ) : null}
        <div className="workflow-intake">
          <div className="workflow-field">
            <label htmlFor="workflow-artifact">Use a file already in this case</label>
            <select
              id="workflow-artifact"
              value={selectedArtifactId ?? ""}
              onChange={(event) => onSelectArtifact(event.target.value)}
              disabled={artifacts.length === 0 && uploaded === null}
            >
              <option value="" disabled>
                Select a file
              </option>
              {artifacts.map((artifact) => (
                <option key={artifact.id} value={artifact.id}>
                  {artifact.label}
                </option>
              ))}
              {uploaded && !artifacts.some((artifact) => artifact.id === uploaded.artifact_id) ? (
                <option value={uploaded.artifact_id}>{uploaded.name}</option>
              ) : null}
              {selectedArtifactId && !selectedArtifact && !selectedUpload ? (
                <option value={selectedArtifactId}>Selected file</option>
              ) : null}
            </select>
            <p className="muted-copy">Saved in {caseSlug}.</p>
          </div>
          <form
            className="workflow-field"
            onSubmit={(event) => {
              event.preventDefault();
              if (!file || file.size > uploadLimit) return;
              void mutate(
                "uploading",
                (signal) => client.uploadArtifact(file, signal),
                (result) => {
                  setUploaded(result);
                  setFile(null);
                  if (fileInput.current) fileInput.current.value = "";
                  onSelectArtifact(result.artifact_id);
                  refreshCallback.current();
                },
                "The upload could not finish. Check your connection to the local dashboard and try again.",
              );
            }}
          >
            <label htmlFor="workflow-upload">Or add a file from your computer</label>
            <input
              ref={fileInput}
              id="workflow-upload"
              type="file"
              disabled={!available}
              aria-describedby="workflow-upload-help"
              onChange={(event) => {
                const nextFile = event.target.files?.[0] ?? null;
                setFile(nextFile);
                setActionError(
                  nextFile && nextFile.size > uploadLimit
                    ? `Choose a file smaller than ${uploadLimitLabel}. This file has not been uploaded.`
                    : null,
                );
              }}
            />
            <p id="workflow-upload-help" className="muted-copy">
              Added to your local case. Up to {uploadLimitLabel} per file.
            </p>
            <button
              type="submit"
              className="button button--secondary"
              disabled={!available || file === null || file.size > uploadLimit}
            >
              {working === "uploading" ? "Adding file…" : "Add file to case"}
            </button>
          </form>
        </div>
      </section>

      <section className="panel workflow-step" aria-labelledby="workflow-check-title">
        <h2 ref={checksHeading} id="workflow-check-title" tabIndex={-1}>
          3. Gather information
        </h2>
        {selectedArtifactId ? (
          <p>
            Ready to inspect <strong>{selectedName}</strong>.
          </p>
        ) : (
          <p>Choose a file above to begin.</p>
        )}
        <div className="workflow-checks">
          <div>
            <h3>Identify the software</h3>
            <p>
              Read file metadata, recognizable text, and supported package details to build a
              software summary.
            </p>
            <button
              type="button"
              className="button"
              disabled={!available || !selectedArtifactId || activeJob}
              onClick={() => startJob("analyse")}
            >
              {working === "starting" ? "Starting check…" : "Analyze file"}
            </button>
          </div>
          <div>
            <h3>Explore a ZIP or TAR archive</h3>
            <p>
              Extract supported archive members into the case so you can select and inspect the
              files inside.
            </p>
            <button
              type="button"
              className="button button--secondary"
              disabled={!available || !selectedArtifactId || activeJob}
              onClick={() => startJob("decompose")}
            >
              Inspect archive contents
            </button>
          </div>
        </div>
        {goal === "compare" ? (
          <section className="workflow-comparison" aria-labelledby="workflow-comparison-title">
            <h3 id="workflow-comparison-title">Compare two versions</h3>
            <p>
              Run Analyze file for both versions before comparing. This check compares saved file
              and package evidence; program behavior remains untested.
            </p>
            <form
              onSubmit={(event) => {
                event.preventDefault();
                if (selectedArtifactId && candidateIsAvailable)
                  startComparison(selectedArtifactId, candidateArtifactId);
              }}
            >
              <div className="workflow-field">
                <p>
                  Baseline:{" "}
                  <strong>{selectedArtifactId ? selectedName : "Choose a file in step 2"}</strong>
                </p>
                <label htmlFor="workflow-candidate">Candidate version</label>
                <select
                  id="workflow-candidate"
                  value={candidateIsAvailable ? candidateArtifactId : ""}
                  onChange={(event) => setCandidateArtifactId(event.target.value)}
                  disabled={!available || !selectedArtifactId}
                  aria-describedby="workflow-comparison-help"
                >
                  <option value="" disabled>
                    Choose a different file
                  </option>
                  {candidateOptions.map((artifact) => (
                    <option value={artifact.id} key={artifact.id}>
                      {artifact.label}
                    </option>
                  ))}
                  {uploaded &&
                  uploaded.artifact_id !== selectedArtifactId &&
                  !artifacts.some((artifact) => artifact.id === uploaded.artifact_id) ? (
                    <option value={uploaded.artifact_id}>{uploaded.name}</option>
                  ) : null}
                </select>
                <p id="workflow-comparison-help" className="muted-copy">
                  Choose the later version. Add it in step 2 if it is not in this case yet.
                </p>
              </div>
              <div className="button-group">
                <button
                  type="submit"
                  className="button"
                  disabled={
                    !available ||
                    !selectedArtifactId ||
                    !candidateIsAvailable ||
                    activeJob ||
                    activeCandidateJob
                  }
                >
                  {working === "comparing" ? "Starting comparison…" : "Run comparison"}
                </button>
                <button
                  type="button"
                  className="button button--secondary"
                  onClick={() => onNavigate("comparisons")}
                >
                  Open saved comparisons
                </button>
              </div>
            </form>
          </section>
        ) : null}
        {jobs.length > 0 ? (
          <section
            className="workflow-jobs"
            aria-label="Checks for selected software"
            aria-live="polite"
          >
            {[...jobs]
              .sort((a, b) => b.created_at.localeCompare(a.created_at))
              .map((job) => (
                <article key={job.id} className="workflow-job">
                  <div>
                    <strong>
                      {JOB_ACTION_LABELS[job.action]} ·{" "}
                      {job.action === "compare" && job.status === "running"
                        ? "Comparing files"
                        : JOB_LABELS[job.status]}
                    </strong>
                    {job.action === "compare" ? (
                      <p>
                        {artifacts.find((artifact) => artifact.id === job.artifact_id)?.label ??
                          "Baseline file"}{" "}
                        →{" "}
                        {artifacts.find((artifact) => artifact.id === job.candidate_artifact_id)
                          ?.label ?? "Candidate file"}
                      </p>
                    ) : null}
                    <p>{job.message}</p>
                  </div>
                  <div className="workflow-job__actions">
                    {job.status === "queued" ? (
                      <button
                        type="button"
                        className="button button--secondary"
                        disabled={!available}
                        onClick={() =>
                          void mutate(
                            "cancelling",
                            (signal) => client.cancelAnalysisJob(job.id, signal),
                            updateJob,
                            "Could not cancel this check. It may have started; refresh its status.",
                          )
                        }
                      >
                        Cancel queued check
                      </button>
                    ) : null}
                    {job.status === "complete" ? (
                      <button
                        type="button"
                        className="button button--secondary"
                        onClick={() =>
                          onNavigate(job.action === "compare" ? "comparisons" : "overview")
                        }
                      >
                        {job.action === "compare" ? "Read comparison" : "Read software summary"}
                      </button>
                    ) : null}
                    {["failed", "interrupted", "cancelled"].includes(job.status) ? (
                      <button
                        type="button"
                        className="button button--secondary"
                        disabled={
                          !available ||
                          activeJob ||
                          (job.action === "compare" && !job.candidate_artifact_id)
                        }
                        onClick={() => retryJob(job)}
                      >
                        Retry check
                      </button>
                    ) : null}
                  </div>
                </article>
              ))}
          </section>
        ) : null}
        {paused ? (
          <div className="workflow-feedback" role="status">
            <p>Automatic status updates are paused. Your check continues on the local server.</p>
            <button
              type="button"
              className="button button--secondary"
              onClick={() => setRevision((value) => value + 1)}
            >
              Resume status updates
            </button>
          </div>
        ) : null}
        {workflow?.jobs_truncated ? (
          <p className="muted-copy">
            This history includes active checks and recently updated checks from a 50-record case
            preview. Older checks remain saved in the case.
          </p>
        ) : null}
      </section>

      <section className="panel workflow-step" aria-labelledby="workflow-review-title">
        <h2 ref={notesHeading} id="workflow-review-title" tabIndex={-1}>
          4. Review and leave a note
        </h2>
        <p>Read the evidence, then record what you learned or what still needs attention.</p>
        <div className="button-group">
          <button
            type="button"
            className="button button--secondary"
            disabled={!selectedArtifactId}
            onClick={() => onNavigate("overview")}
          >
            Read software summary
          </button>
          <button
            type="button"
            className="button button--secondary"
            disabled={!selectedArtifactId}
            onClick={() => onNavigate("findings")}
          >
            Review findings
          </button>
        </div>
        <form
          className="workflow-review-form"
          onSubmit={(event) => {
            event.preventDefault();
            if (!selectedArtifactId || !note.trim()) return;
            const artifactId = selectedArtifactId;
            void mutate(
              "saving",
              (signal) => client.addReview(artifactId, outcome, note.trim(), signal),
              (result) => {
                setWorkflow((current) =>
                  current ? { ...current, reviews: [result, ...current.reviews] } : current,
                );
                if (selection.current === artifactId) {
                  setNote("");
                  setNotice("Review note saved for this file.");
                }
                setRevision((value) => value + 1);
                refreshCallback.current();
              },
              "Your note could not be saved. Your text is still here; check the connection and try again.",
            );
          }}
        >
          <div className="workflow-field">
            <label htmlFor="workflow-outcome">Your assessment</label>
            <select
              id="workflow-outcome"
              value={outcome}
              disabled={!available || !selectedArtifactId}
              onChange={(event) => setOutcome(event.target.value as ReviewOutcome)}
            >
              <option value="reviewed">Reviewed</option>
              <option value="follow-up">Needs follow-up</option>
            </select>
          </div>
          <div className="workflow-field">
            <label htmlFor="workflow-note">
              Note for {selectedArtifactId ? selectedName : "the selected file"}
            </label>
            <textarea
              id="workflow-note"
              value={note}
              rows={4}
              maxLength={2000}
              disabled={!available || !selectedArtifactId}
              aria-describedby="workflow-note-help"
              placeholder="What did you learn? What should someone check next?"
              onChange={(event) => setNote(event.target.value)}
            />
            <p id="workflow-note-help" className="muted-copy">
              Your assessment is saved separately from analysis evidence. {note.length}/2000
              characters.
            </p>
          </div>
          <button
            type="submit"
            className="button"
            disabled={!available || !selectedArtifactId || !note.trim()}
          >
            {working === "saving" ? "Saving note…" : "Save review note"}
          </button>
        </form>
        {reviews.length > 0 ? (
          <section className="workflow-reviews" aria-label="Saved review notes">
            {[...reviews]
              .sort((a, b) => b.created_at.localeCompare(a.created_at))
              .map((review) => (
                <article className="workflow-review" key={review.id}>
                  <div>
                    <strong>
                      {review.outcome === "follow-up" ? "Needs follow-up" : "Reviewed"}
                    </strong>
                    <time dateTime={review.created_at}>
                      {new Date(review.created_at).toLocaleString()}
                    </time>
                  </div>
                  <p>{review.note}</p>
                </article>
              ))}
          </section>
        ) : null}
        {workflow?.reviews_truncated ? (
          <p className="muted-copy">
            Notes for this file are shown from the latest 100 notes across the case. Older notes
            remain saved in the case.
          </p>
        ) : null}
      </section>
    </div>
  );
}
