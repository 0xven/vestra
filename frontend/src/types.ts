export interface Integration {
  id: string;
  name: string;
  mark: string;
  color: string;
  /** What the connector would collect. Shown as chips on the card. */
  categories: string[];
  /** The browse axis: which part of the stack this belongs to. */
  group: IntegrationGroup;
}

export type IntegrationGroup =
  | "Cloud infrastructure"
  | "Identity and access"
  | "Devices and endpoints"
  | "Code and development"
  | "Security and vulnerabilities"
  | "Observability and logging"
  | "Ticketing and projects"
  | "People and HR"
  | "Data platforms"
  | "Communication"
  | "Business systems";

export interface AutomatedTest {
  id: string;
  name: string;
  description: string;
  category: string;
  source: string;
  owner: string;
  state: "passing" | "failing" | "overdue";
  resources: number;
  failing: number;
  lastRun: string;
  frameworks: string[];
}

export interface MonitoringEvent {
  id: string;
  at: string;
  actor: string;
  action: string;
  target: string;
  detail: string;
  severity: "info" | "warning" | "critical" | "success";
  source: string;
}

