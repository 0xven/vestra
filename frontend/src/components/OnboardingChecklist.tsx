import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Circle, CircleCheck, ListChecks, TriangleAlert } from "lucide-react";
import { Link } from "react-router";
import clsx from "clsx";
import { Badge, Button, Card, Progress, useToast } from "./ui";
import { AppApiError } from "../lib/appApi";
import {
  dismissOnboarding,
  fetchOnboardingStatus,
  onboardingQueryKeys,
  restoreOnboarding,
} from "../lib/onboardingApi";
import { usePermissions } from "../lib/permissions";

function safeAppHref(href: string): string {
  return href.startsWith("/") && !href.startsWith("//") ? href : "/dashboard";
}

/**
 * Zero-to-audit-ready setup checklist backed by `GET /api/v1/onboarding`.
 *
 * Returns null while loading or when the endpoint is unavailable so screens
 * and isolated tests without onboarding data continue working cleanly.
 */
export function OnboardingChecklist() {
  const queryClient = useQueryClient();
  const { can } = usePermissions();
  const toast = useToast();
  const canManage = can("org_settings:manage");
  const [expandedOverride, setExpandedOverride] = useState(false);

  const onboarding = useQuery({
    queryKey: onboardingQueryKeys.status,
    queryFn: fetchOnboardingStatus,
    retry: false,
  });

  const dismiss = useMutation({
    mutationFn: dismissOnboarding,
    onSuccess: (next) => {
      queryClient.setQueryData(onboardingQueryKeys.status, next);
      setExpandedOverride(false);
    },
    onError: (error) => {
      const message = error instanceof AppApiError ? error.message : "Could not dismiss setup checklist.";
      toast.push({ title: "Could not update checklist", body: message, tone: "error" });
    },
  });

  const restore = useMutation({
    mutationFn: restoreOnboarding,
    onSuccess: (next) => {
      queryClient.setQueryData(onboardingQueryKeys.status, next);
      setExpandedOverride(true);
    },
    onError: (error) => {
      const message = error instanceof AppApiError ? error.message : "Could not restore setup checklist.";
      toast.push({ title: "Could not update checklist", body: message, tone: "error" });
    },
  });

  if (onboarding.isPending || onboarding.isError || !onboarding.data) {
    return null;
  }

  const data = onboarding.data;
  const collapsed = (data.dismissed || data.all_complete) && !expandedOverride;

  const handleShow = () => {
    if (data.dismissed && canManage) {
      restore.mutate();
      return;
    }
    setExpandedOverride(true);
  };

  if (collapsed) {
    return (
      <Card
        role="region"
        aria-label="Workspace setup checklist"
        className="flex flex-wrap items-center justify-between gap-3 px-5 py-3"
      >
        <div className="flex flex-wrap items-center gap-2.5 min-w-0">
          <span
            className="grid place-items-center shrink-0"
            style={{
              width: 28,
              height: 28,
              borderRadius: "var(--radius-xs)",
              background: data.all_complete ? "var(--green-soft)" : "var(--subtle-2)",
              color: data.all_complete ? "var(--green-ink)" : "var(--muted)",
            }}
            aria-hidden="true"
          >
            {data.all_complete ? <CircleCheck size={15} /> : <ListChecks size={15} />}
          </span>
          <span style={{ fontSize: "var(--text-sm)", fontWeight: 620, color: "var(--ink)" }}>
            Setup checklist ({data.completed_count}/{data.total_count} complete)
          </span>
          {data.all_complete && <Badge tone="green">Audit ready</Badge>}
        </div>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          onClick={handleShow}
          loading={restore.isPending}
        >
          Show
        </Button>
      </Card>
    );
  }

  const liveChecksStep = data.steps.find((step) => step.id === "live_checks_run");
  const showDemoNote = data.has_demo_only_runs && !liveChecksStep?.completed;
  const nextStepId = data.steps.find((step) => !step.completed)?.id ?? null;

  return (
    <Card role="region" aria-label="Workspace setup checklist" className="overflow-hidden">
      <header
        className="flex flex-col gap-3"
        style={{ padding: "20px 22px 16px", borderBottom: "1px solid var(--line)" }}
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <span className="section-kicker">Workspace setup</span>
            <h2
              style={{
                margin: "0 0 4px",
                fontSize: "var(--text-lg)",
                fontWeight: 700,
                letterSpacing: "-0.022em",
              }}
            >
              Zero-to-audit-ready checklist
            </h2>
            <p style={{ margin: 0, color: "var(--muted)", fontSize: "var(--text-sm)", lineHeight: 1.5 }}>
              Progress is derived from real workspace records. Sample data and demo check runs never mark a step complete.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <Badge tone={data.all_complete ? "green" : "blue"}>
              {data.completed_count}/{data.total_count} complete · {data.percent}%
            </Badge>
            {(data.all_complete || data.dismissed) && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => setExpandedOverride(false)}
              >
                Hide
              </Button>
            )}
            {canManage && !data.dismissed && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => dismiss.mutate()}
                loading={dismiss.isPending}
              >
                Dismiss
              </Button>
            )}
          </div>
        </div>

        <Progress
          value={data.percent}
          tone={data.all_complete ? "green" : "purple"}
          label={`Workspace setup progress: ${data.completed_count} of ${data.total_count} milestones complete (${data.percent}%)`}
        />

        {showDemoNote && (
          <div
            role="status"
            className="flex items-start gap-2.5"
            style={{
              padding: "10px 12px",
              borderRadius: "var(--radius-sm)",
              border: "1px solid color-mix(in srgb, var(--amber) 30%, var(--line))",
              background: "var(--amber-soft)",
              color: "var(--amber-ink)",
              fontSize: "var(--text-sm)",
              lineHeight: 1.45,
            }}
          >
            <TriangleAlert size={16} className="shrink-0 mt-0.5" aria-hidden="true" />
            <span>Demo runs do not advance setup. Run a live connector scan when ready.</span>
          </div>
        )}
      </header>

      <ol className="list-none m-0 p-0">
        {data.steps.map((step, index) => {
          const isNext = step.id === nextStepId;
          return (
            <li
              key={step.id}
              className="flex flex-col sm:flex-row sm:items-center gap-3"
              style={{
                padding: "14px 22px",
                borderTop: index === 0 ? "none" : "1px solid var(--line)",
                background: step.completed ? "var(--subtle)" : "var(--surface)",
              }}
            >
              <span
                className="grid place-items-center shrink-0"
                style={{
                  width: 32,
                  height: 32,
                  borderRadius: "var(--radius-sm)",
                  background: step.completed
                    ? "var(--green-soft)"
                    : isNext
                      ? "var(--accent-soft)"
                      : "var(--subtle-2)",
                  color: step.completed
                    ? "var(--green-ink)"
                    : isNext
                      ? "var(--accent-dark)"
                      : "var(--muted)",
                }}
                aria-hidden="true"
              >
                {step.completed ? <CircleCheck size={17} /> : <Circle size={17} />}
              </span>

              <div className="flex-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <strong
                    style={{
                      fontSize: "var(--text-base)",
                      fontWeight: 650,
                      letterSpacing: "-0.01em",
                      color: step.completed ? "var(--ink-2)" : "var(--ink)",
                    }}
                  >
                    {step.title}
                  </strong>
                  {step.completed && <Badge tone="green">Complete</Badge>}
                  {isNext && <Badge tone="purple">Next step</Badge>}
                </div>
                <p
                  style={{
                    margin: "2px 0 0",
                    fontSize: "var(--text-sm)",
                    color: "var(--muted)",
                    lineHeight: 1.45,
                  }}
                >
                  {step.description}
                </p>
                <small
                  style={{
                    display: "block",
                    marginTop: "4px",
                    fontSize: "var(--text-xs)",
                    fontWeight: 560,
                    color: step.completed ? "var(--green-ink)" : "var(--ink-2)",
                  }}
                >
                  {step.detail}
                </small>
              </div>

              <div className="shrink-0">
                <Link
                  to={safeAppHref(step.href)}
                  className={clsx(
                    "button button--sm",
                    step.completed
                      ? "button--ghost"
                      : isNext
                        ? "button--primary"
                        : "button--default",
                  )}
                >
                  {step.cta_label}
                  <ArrowRight size={14} aria-hidden="true" />
                </Link>
              </div>
            </li>
          );
        })}
      </ol>
    </Card>
  );
}
