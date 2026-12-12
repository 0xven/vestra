/**
 * Prebuilt policy templates.
 *
 * The prose here is original Vestra content. It is written to be structurally
 * complete and defensible, not to reproduce any vendor's policy library. Have
 * counsel and the accountable security owner review wording before adoption.
 */

export type PolicyVariableId =
  | "companyName"
  | "legalEntity"
  | "securityOfficer"
  | "securityOfficerTitle"
  | "effectiveDate"
  | "reviewCadence"
  | "jurisdiction"
  | "contactEmail";

export interface PolicyVariable {
  id: PolicyVariableId;
  label: string;
  hint: string;
  placeholder: string;
  required: boolean;
  /** Prefilled where a conventional default is safer than an empty field. */
  defaultValue?: string;
  options?: string[];
}

export const policyVariables: PolicyVariable[] = [
  { id: "companyName", label: "Company name", hint: "Used throughout the policy body as the acting organization.", placeholder: "Acme Corp", required: true },
  { id: "legalEntity", label: "Legal entity", hint: "The registered entity named in the approval block.", placeholder: "Acme Corporation", required: true },
  { id: "securityOfficer", label: "Accountable owner", hint: "The person who approves the policy and owns exceptions.", placeholder: "Alex Rivera", required: true },
  { id: "securityOfficerTitle", label: "Owner title", hint: "Shown next to the owner in the approval block.", placeholder: "Chief Information Security Officer", required: true, defaultValue: "Chief Information Security Officer" },
  { id: "effectiveDate", label: "Effective date", hint: "The date the policy takes effect once approved.", placeholder: "September 1, 2026", required: true },
  { id: "reviewCadence", label: "Review cadence", hint: "How often the policy is formally reviewed.", placeholder: "Annually", required: true, defaultValue: "Annually", options: ["Annually", "Semi-annually", "Quarterly"] },
  { id: "jurisdiction", label: "Governing jurisdiction", hint: "Drives the governing-law and disclosure language.", placeholder: "Delaware, United States", required: true },
  { id: "contactEmail", label: "Security contact", hint: "Where personnel report concerns and request exceptions.", placeholder: "security@example.com", required: true },
];

export interface PolicySection {
  heading: string;
  body: string[];
}

/** Catalog framework ids, as the Controls page and the catalog index name them. */
export const SOC2_FRAMEWORK_ID = "soc2";
export const PCI_FRAMEWORK_ID = "pci-dss-4";

/**
 * The criteria and requirements a policy addresses, as bare catalog control ids.
 * These are navigation aids, not claims: the lists are deliberately conservative
 * and each one should be confirmed with the auditor. They are never sent to the
 * API. A generated draft is not linked to any control, because a linked policy
 * counts as proof of a control (KLR-046) and a draft must not raise readiness.
 */
export interface PolicyCriteria {
  soc2: string[];
  pci: string[];
}

export type PolicyCategory = "Governance" | "Access" | "Operations" | "Data" | "Engineering" | "Resilience" | "People" | "Privacy";

export interface PolicyTemplate {
  id: string;
  name: string;
  category: PolicyCategory;
  summary: string;
  /** Display labels only. "SOC 2" and "PCI DSS 4.0.1" appear exactly when `criteria` has entries for them. */
  frameworks: string[];
  criteria: PolicyCriteria;
  sections: PolicySection[];
}

/** Where a criterion opens on the Controls page. */
export function criterionPath(frameworkId: string, code: string): string {
  return `/controls?framework=${encodeURIComponent(frameworkId)}&control=${encodeURIComponent(code)}`;
}

/** The non-empty criteria groups of a template, in display order, ready to render as labelled links. */
export function criteriaGroups(template: PolicyTemplate): Array<{ frameworkId: string; label: string; codes: string[] }> {
  return [
    { frameworkId: SOC2_FRAMEWORK_ID, label: "SOC 2", codes: template.criteria.soc2 },
    { frameworkId: PCI_FRAMEWORK_ID, label: "PCI DSS 4.0.1", codes: template.criteria.pci },
  ].filter(group => group.codes.length > 0);
}

const approvalSection: PolicySection = {
  heading: "Approval and review",
  body: [
    "This policy is approved by {{securityOfficer}}, {{securityOfficerTitle}} of {{legalEntity}}, and takes effect on {{effectiveDate}}.",
    "It is reviewed {{reviewCadence}} and after any material change to the business, its systems, or the regulatory obligations that apply in {{jurisdiction}}. The review is recorded with the reviewer, the date, and any change made.",
    "Exceptions require written approval from {{securityOfficer}}. An approved exception records the scope, the compensating control, and an expiry date. Exceptions do not renew automatically.",
    "Questions, suspected violations, and exception requests go to {{contactEmail}}.",
  ],
};

const scopeSection = (subject: string): PolicySection => ({
  heading: "Scope",
  body: [
    `This policy applies to all {{companyName}} personnel, including employees, contractors, interns, and temporary staff, and to any third party acting on behalf of {{companyName}} with access to ${subject}.`,
    "It covers company owned and personally owned devices used for company work, all production and non-production environments, and all locations from which company work is performed.",
    "Where this policy conflicts with a customer contract or a legal obligation in {{jurisdiction}}, the stricter requirement applies.",
  ],
});

export const policyTemplates: PolicyTemplate[] = [
  {
    id: "information-security",
    name: "Information Security Policy",
    category: "Governance",
    summary: "The umbrella policy that establishes the security program, assigns accountability, and sets the expectations every other policy refines.",
    frameworks: ["PCI DSS 4.0.1", "SOC 2", "ISO 27001:2022"],
    criteria: { soc2: ["CC1.3", "CC2.2", "CC5.3"], pci: ["12.1.1", "12.1.2"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "{{companyName}} depends on the confidentiality, integrity, and availability of the information entrusted to it by customers, employees, and partners. This policy establishes the security program that protects that information and defines who is accountable for it.",
          "The program is risk driven. Controls are selected because they reduce an identified risk to an acceptable level, not because they are conventional.",
        ],
      },
      scopeSection("company information or systems"),
      {
        heading: "Roles and responsibilities",
        body: [
          "{{securityOfficer}}, {{securityOfficerTitle}}, owns the security program, approves this policy and its supporting policies, and reports program status to leadership.",
          "System and application owners are accountable for the controls protecting the assets they own, including access reviews, patching, logging, and evidence of operation.",
          "Every person in scope is responsible for protecting the information they handle, using only approved systems for company work, and reporting suspected security events promptly to {{contactEmail}}.",
        ],
      },
      {
        heading: "Program requirements",
        body: [
          "Information is classified, and handling requirements follow the classification. Systems processing regulated or customer data receive the strongest protection.",
          "Risks are identified, recorded in a register with an owner, assessed for likelihood and impact, and treated by mitigating, transferring, avoiding, or formally accepting them.",
          "Access is granted on least privilege and business need, reviewed on a defined cadence, and removed promptly when a role changes or ends.",
          "Security events are detected, triaged, contained, and reviewed afterwards so the cause is addressed rather than the symptom.",
          "Third parties are assessed before they receive access and reassessed on a cadence proportional to the risk they carry.",
        ],
      },
      {
        heading: "Compliance and enforcement",
        body: [
          "Compliance with this policy is monitored through automated checks, evidence review, and internal assessment. Findings are assigned an owner and a remediation date.",
          "Violations may lead to removal of access and disciplinary action up to termination, and may be reported to authorities where the law of {{jurisdiction}} requires it.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "acceptable-use",
    name: "Acceptable Use Policy",
    category: "Governance",
    summary: "What personnel may and may not do with company systems, data, and accounts, including approved use of AI tools.",
    frameworks: ["PCI DSS 4.0.1", "SOC 2", "ISO 27001:2022"],
    criteria: { soc2: ["CC2.2", "CC6.8"], pci: ["12.2.1"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "This policy sets the boundaries for using {{companyName}} systems, networks, accounts, and data so that ordinary daily work does not create avoidable risk.",
        ],
      },
      scopeSection("company systems, accounts, or data"),
      {
        heading: "Acceptable use",
        body: [
          "Use company systems for company business. Incidental personal use is permitted where it does not consume meaningful resources, expose company data, or breach any other policy.",
          "Access only the data your role requires. Do not browse records out of curiosity, and do not share your credentials with anyone, including colleagues.",
          "Store company data only in approved systems. Do not move it to personal accounts, personal storage, or unapproved third party services.",
          "Use approved tools for company work. Requests for new tools go to {{contactEmail}} before any company data is entered into them.",
        ],
      },
      {
        heading: "Artificial intelligence tools",
        body: [
          "Only AI tools recorded in the {{companyName}} AI inventory and approved for the relevant data class may be used for company work.",
          "Do not enter customer data, credentials, regulated data, source code, or unreleased business information into an unapproved AI tool.",
          "Output from an AI tool is a draft. A person remains accountable for reviewing it for accuracy, bias, and disclosure before it is used or shared.",
        ],
      },
      {
        heading: "Prohibited use",
        body: [
          "Do not attempt to bypass a security control, escalate your own privileges, or test the security of a system you are not authorized to test.",
          "Do not install software that circumvents endpoint management, disable required security agents, or connect unmanaged devices to production networks.",
          "Do not use company systems to harass, to infringe intellectual property, or for any unlawful activity under the law of {{jurisdiction}}.",
        ],
      },
      {
        heading: "Monitoring",
        body: [
          "{{companyName}} logs and monitors the use of its systems to operate them securely, investigate incidents, and satisfy legal obligations. Personnel should not expect privacy in company systems beyond what the law of {{jurisdiction}} requires.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "access-control",
    name: "Access Control Policy",
    category: "Access",
    summary: "How identities are provisioned, authenticated, authorized, reviewed, and removed across every system.",
    frameworks: ["PCI DSS 4.0.1", "SOC 2", "ISO 27001:2022"],
    criteria: { soc2: ["CC6.1", "CC6.2", "CC6.3"], pci: ["7.1.1", "7.2.1", "7.2.2", "7.2.4", "8.1.1", "8.2.1", "8.4.2"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "Most security incidents begin with an identity. This policy defines how {{companyName}} controls who can reach which system, with what privilege, and for how long.",
        ],
      },
      scopeSection("any system that authenticates users or services"),
      {
        heading: "Identity and authentication",
        body: [
          "Every person has a unique named account. Shared and generic accounts are prohibited except for documented service accounts with a named human owner.",
          "Multi-factor authentication is required for all remote access, all administrative access, and all access to systems holding customer or regulated data.",
          "Passwords meet the current length and complexity standard, are never reused across systems, and are stored only in the approved password manager.",
          "Service accounts and API credentials are issued with the narrowest scope that works, stored in the approved secret manager, and rotated on a defined schedule.",
        ],
      },
      {
        heading: "Authorization",
        body: [
          "Access is granted on least privilege and business need. Standing administrative access is minimized in favor of time bound elevation that is logged.",
          "Access requests are approved by the system owner and the requester's manager. The approval record names the requester, the access granted, the business reason, and the approver.",
          "Segregation of duties is maintained so that no single person can both make and approve a change to a production system holding regulated data.",
        ],
      },
      {
        heading: "Review and removal",
        body: [
          "Access to systems holding customer or regulated data is reviewed at least quarterly. Every reviewer records a keep or remove decision with a justification for each retained privilege.",
          "Access is removed within one business day of a departure and within five business days of a role change that no longer requires it.",
          "Removal is verified rather than assumed. The evidence of removal is retained.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "incident-response",
    name: "Incident Response Policy",
    category: "Resilience",
    summary: "How security events are detected, escalated, contained, communicated, and learned from.",
    frameworks: ["PCI DSS 4.0.1", "SOC 2", "ISO 27001:2022"],
    criteria: { soc2: ["CC7.3", "CC7.4", "CC7.5"], pci: ["12.10.1", "12.10.2"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "This policy establishes how {{companyName}} responds to a security incident so that response is fast, coordinated, and evidenced rather than improvised.",
        ],
      },
      scopeSection("company systems, data, or personnel"),
      {
        heading: "Definitions and severity",
        body: [
          "A security event is any observable occurrence relevant to the security of a system. An incident is an event that has compromised, or is reasonably likely to compromise, the confidentiality, integrity, or availability of company or customer information.",
          "Severity one covers confirmed unauthorized access to customer or regulated data, or a loss of a critical service. Severity two covers a contained compromise or a significant control failure. Severity three covers a minor issue with no data exposure.",
        ],
      },
      {
        heading: "Roles",
        body: [
          "{{securityOfficer}} is the incident commander for severity one and severity two incidents, or names a delegate.",
          "The commander owns the response, decides on containment actions, and is the single point of authority for external communication.",
          "Engineering, legal, communications, and support provide named responders who are reachable during an active incident.",
        ],
      },
      {
        heading: "Response process",
        body: [
          "Report suspected incidents immediately to {{contactEmail}}. Reporting in good faith is expected and is never penalized, including when the reporter caused the issue.",
          "Triage confirms whether the event is an incident, assigns severity, and starts a timeline that records every action with its time and actor.",
          "Contain first, then eradicate, then recover. Preserve evidence before rebuilding a compromised system.",
          "Notify affected customers, regulators, and card brands within the windows required by contract and by the law of {{jurisdiction}}. Legal counsel approves the content of external notifications.",
        ],
      },
      {
        heading: "After the incident",
        body: [
          "Every severity one and severity two incident gets a written review within ten business days covering the timeline, the root cause, the customer impact, and the corrective actions with owners and dates.",
          "The review is blameless in tone and specific in outcome. Corrective actions are tracked to completion.",
          "The response plan is exercised at least {{reviewCadence}} through a tabletop or simulation, and the exercise result is retained as evidence.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "data-retention",
    name: "Data Classification and Retention Policy",
    category: "Data",
    summary: "How information is classified, handled at each level, retained, and destroyed.",
    frameworks: ["PCI DSS 4.0.1", "SOC 2", "ISO 27001:2022"],
    criteria: { soc2: ["CC6.5", "C1.1", "C1.2"], pci: ["3.1.1", "3.2.1"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "Protection should match sensitivity. This policy defines how {{companyName}} classifies information and what handling, retention, and destruction each class requires.",
        ],
      },
      scopeSection("company or customer information in any form"),
      {
        heading: "Classification levels",
        body: [
          "Restricted covers regulated and customer identifying information, including account data, government identifiers, and financial records. It is encrypted at rest and in transit, access is logged, and it never leaves approved systems.",
          "Confidential covers internal business information such as contracts, financials, source code, and personnel records. Access follows business need.",
          "Internal covers routine operational information that is not intended for publication but would cause little harm if disclosed.",
          "Public covers information approved for release. Only authorized people may reclassify information as public.",
        ],
      },
      {
        heading: "Handling",
        body: [
          "Restricted and confidential information is stored only in approved systems, is not sent over unencrypted channels, and is not copied to local or personal storage.",
          "Restricted information is masked or truncated wherever the full value is not needed for the business purpose.",
          "Printing restricted information requires a business reason, and printed copies are secured and destroyed when no longer needed.",
        ],
      },
      {
        heading: "Retention and destruction",
        body: [
          "Information is retained only as long as a business purpose or a legal obligation in {{jurisdiction}} requires. Retention periods are documented per system and reviewed {{reviewCadence}}.",
          "When a retention period ends, information is destroyed in a way that makes recovery infeasible, and the destruction is recorded.",
          "Backups follow the same retention rules as the systems they protect. Legal holds override scheduled destruction until the hold is lifted.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "vendor-management",
    name: "Third Party and Vendor Management Policy",
    category: "Operations",
    summary: "How vendors are assessed before onboarding, monitored while engaged, and offboarded safely.",
    frameworks: ["PCI DSS 4.0.1", "SOC 2", "ISO 27001:2022"],
    criteria: { soc2: ["CC9.2"], pci: ["12.8.1", "12.8.2", "12.8.4"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "Work delegated to a third party does not delegate the risk. This policy defines how {{companyName}} evaluates and monitors the vendors it depends on.",
        ],
      },
      scopeSection("company data, systems, or facilities through a third party"),
      {
        heading: "Assessment before engagement",
        body: [
          "Every vendor is assigned an inherent risk rating based on the data it will access, the availability the business needs from it, and its role in regulated processes.",
          "Critical and high risk vendors provide current independent assurance, such as a SOC 2 Type II report, an ISO 27001 certificate, or a PCI attestation, before access is granted.",
          "Gaps found during assessment are recorded with a decision to remediate, accept with a compensating control, or decline the vendor.",
          "Contracts with vendors handling restricted information include confidentiality, security requirements, breach notification timelines, subprocessor disclosure, and a right to review.",
        ],
      },
      {
        heading: "Ongoing monitoring",
        body: [
          "Critical vendors are reassessed at least annually. Others are reassessed on a cadence proportional to their risk rating.",
          "Assurance documents are tracked with an expiry date, and expiring documents are chased before they lapse.",
          "A vendor security incident that affects {{companyName}} data is handled through the incident response process.",
        ],
      },
      {
        heading: "Offboarding",
        body: [
          "When an engagement ends, access is revoked, credentials are rotated, and the vendor confirms in writing that company data has been returned or destroyed.",
          "The vendor inventory is updated so the record reflects reality rather than history.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "change-management",
    name: "Change Management Policy",
    category: "Engineering",
    summary: "How changes to production systems are proposed, reviewed, tested, released, and rolled back.",
    frameworks: ["PCI DSS 4.0.1", "SOC 2", "ISO 27001:2022"],
    criteria: { soc2: ["CC8.1"], pci: ["6.5.1"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "Most outages are self inflicted. This policy defines how {{companyName}} changes production systems without breaking them or weakening a control.",
        ],
      },
      scopeSection("production systems, infrastructure, or application code"),
      {
        heading: "Change requirements",
        body: [
          "Every production change is recorded with its purpose, its scope, its author, its reviewer, and its rollback plan.",
          "Changes are peer reviewed before release. The author does not approve their own change to a system holding customer or regulated data.",
          "Automated tests and required status checks pass before a change reaches production. Protected branches enforce this rather than relying on convention.",
          "Development, test, and production environments are separated. Production data is not copied into a lower environment unless it is masked.",
        ],
      },
      {
        heading: "Emergency changes",
        body: [
          "An emergency change may bypass the normal review to restore service or close an active security exposure.",
          "Emergency changes are announced at the time, reviewed retrospectively within two business days, and recorded with the same detail as a planned change.",
        ],
      },
      {
        heading: "Release and rollback",
        body: [
          "Releases are reversible. A change that cannot be rolled back has a documented forward recovery plan approved before release.",
          "Post release monitoring confirms the change behaved as expected. A failed change is rolled back rather than debugged in production where a rollback is available.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "business-continuity",
    name: "Business Continuity and Disaster Recovery Policy",
    category: "Resilience",
    summary: "Recovery objectives, backup requirements, and the testing that proves recovery actually works.",
    frameworks: ["PCI DSS 4.0.1", "SOC 2", "ISO 27001:2022"],
    criteria: { soc2: ["CC7.5", "CC9.1", "A1.2", "A1.3"], pci: ["12.10.1"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "This policy sets how {{companyName}} keeps critical services available and recovers them when a disruption occurs.",
        ],
      },
      scopeSection("critical business services and the systems supporting them"),
      {
        heading: "Business impact and objectives",
        body: [
          "Critical services are identified through a business impact analysis reviewed {{reviewCadence}}. Each has a named owner, a recovery time objective, and a recovery point objective.",
          "Recovery objectives are set by the business need and the commitments in customer contracts, not by what the current architecture happens to achieve.",
        ],
      },
      {
        heading: "Backup and redundancy",
        body: [
          "Data supporting a critical service is backed up on a schedule that meets its recovery point objective, encrypted, and stored so that a single failure or a ransomware event cannot destroy both the primary data and the backup.",
          "Restores are tested on a defined schedule. A backup that has never been restored is not evidence of recovery capability.",
        ],
      },
      {
        heading: "Testing and activation",
        body: [
          "The continuity plan is exercised at least {{reviewCadence}}. The exercise records the scenario, the participants, the measured recovery time, and the gaps found.",
          "{{securityOfficer}} may activate the plan. Activation notifies the response team, the affected business owners, and where contracts or the law of {{jurisdiction}} require it, customers and regulators.",
          "Gaps found during an exercise or a real activation are tracked to completion with an owner and a date.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "risk-management",
    name: "Risk Management Policy",
    category: "Governance",
    summary: "How risks to company objectives are identified, scored, treated, accepted, and reassessed when the business changes.",
    frameworks: ["SOC 2"],
    criteria: { soc2: ["CC3.1", "CC3.2", "CC3.3", "CC3.4"], pci: [] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "{{companyName}} cannot protect everything equally, so this policy sets how risks to its objectives are found, scored, treated, and watched. It turns judgment about what could go wrong into records that a named person owns.",
        ],
      },
      scopeSection("information, systems, or business processes whose failure would affect company objectives"),
      {
        heading: "Objectives and risk tolerance",
        body: [
          "Risk assessment starts from the objectives that matter: the commitments made to customers, the legal and contractual obligations that apply in {{jurisdiction}}, and the operational and financial goals leadership has set. Objectives are written clearly enough that a risk to them can be recognized and measured.",
          "Leadership states how much risk {{companyName}} will accept for each class of objective. A risk above that tolerance needs treatment, or a recorded acceptance from {{securityOfficer}}.",
        ],
      },
      {
        heading: "Identifying risks",
        body: [
          "Risks are identified across the whole organization, not only in technology: people, process, vendors, facilities, data, and the systems that support customer commitments. Sources include incidents, test and audit results, vulnerability findings, vendor assessments, changes in the business, and observations from any person in scope.",
          "Each risk is recorded in the risk register with a description, the objective it threatens, an owner, and the date it was raised. The register is reassessed at least {{reviewCadence}}, and whenever a new product, a new vendor, or a major system change is introduced.",
        ],
      },
      {
        heading: "Assessing and treating risks",
        body: [
          "Likelihood and impact are each rated on the scale defined in the register, and the risk score is the product of the two. The risk owner proposes the ratings and a second reviewer challenges any that look too comfortable.",
          "Each risk above tolerance is treated by mitigating it, transferring it, avoiding the activity, or accepting it. A treatment plan names the actions, the owner, and the due date, and the plan is tracked until the residual risk is re-rated.",
          "Acceptance is approved in writing by {{securityOfficer}} and carries an expiry date, so a risk is never accepted indefinitely by default. A risk owner may not approve the acceptance of their own risk.",
        ],
      },
      {
        heading: "Fraud and misconduct",
        body: [
          "The assessment considers how fraud or misconduct could occur, looking at incentives and pressures, at opportunities created by excess access or weak approvals, and at the reasons a person might give for bending a rule. Findings feed back into access, change, and financial controls.",
        ],
      },
      {
        heading: "Changes that affect risk",
        body: [
          "A change in the business model, in the systems, in leadership, in a key vendor, or in the regulatory landscape of {{jurisdiction}} triggers a reassessment of the risks it touches, before the change takes effect where possible and shortly afterwards where it is not.",
          "The reassessment asks whether existing controls still operate as intended, and whether the change creates a risk that is not yet in the register.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "asset-management",
    name: "Asset Management Policy",
    category: "Operations",
    summary: "How hardware, software, cloud resources, and data stores are inventoried, owned, handed back, and disposed of.",
    frameworks: ["SOC 2", "PCI DSS 4.0.1"],
    criteria: { soc2: ["CC6.1", "CC6.5"], pci: ["12.5.1"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "A company cannot protect, patch, or retire what it does not know it has. This policy defines how {{companyName}} keeps an accurate inventory of its assets and handles each one from acquisition through disposal.",
        ],
      },
      scopeSection("company hardware, software, cloud resources, data stores, and accounts"),
      {
        heading: "Inventory",
        body: [
          "Every asset that stores, processes, or transmits company or customer information is recorded in the asset inventory. The record names the asset, its type, its business purpose, its owner, its location or hosting provider, its data classification, and whether it is in scope for a regulatory or contractual standard such as PCI DSS.",
          "Cloud accounts, production databases, code repositories, and software as a service applications are assets and are recorded alongside physical devices.",
          "Owners confirm the entries they own at least {{reviewCadence}}. An asset with no owner is assigned one or retired. The inventory is reconciled against what discovery tooling and the identity provider report, so that unmanaged assets are found rather than assumed away.",
        ],
      },
      {
        heading: "Acquisition and assignment",
        body: [
          "New assets are approved, recorded before they are used, configured to the company baseline, and assigned to a named person or team. Personal devices are not company assets, but they remain subject to the Acceptable Use Policy when used for company work.",
        ],
      },
      {
        heading: "Return and disposal",
        body: [
          "When a person leaves or an asset is replaced, the asset is returned, wiped, or retired according to its classification. Data on retired storage is made unrecoverable by a method suited to the media, such as cryptographic erasure or physical destruction, before the device leaves company control.",
          "Logical protections, such as access to a cloud resource or a key, are removed only after the data is confirmed destroyed or no longer needed. Disposal is recorded with the asset, the date, the method, and the person or vendor who carried it out, and vendor destruction certificates are retained.",
        ],
      },
      {
        heading: "Lost or stolen assets",
        body: [
          "Loss or theft of any device is reported immediately to {{contactEmail}} and handled as a security incident. The device is locked or wiped remotely where possible, and the access it held is revoked.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "cryptography",
    name: "Cryptography and Key Management Policy",
    category: "Data",
    summary: "When information must be encrypted, which cryptography is acceptable, and how keys and certificates are generated, stored, rotated, and retired.",
    frameworks: ["SOC 2", "PCI DSS 4.0.1"],
    criteria: { soc2: ["CC6.1", "CC6.7"], pci: ["3.5.1", "3.6.1", "3.7.1", "4.2.1"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "Encryption turns a theft or an interception into an inconvenience rather than a breach, provided the algorithms are sound and the keys are well kept. This policy sets when {{companyName}} encrypts information and how it manages the keys.",
        ],
      },
      scopeSection("information protected by encryption, and the keys and certificates that protect it"),
      {
        heading: "Approved cryptography",
        body: [
          "Only publicly reviewed, industry accepted algorithms and protocols are used, at the key lengths and configurations that {{securityOfficer}} approves. Home grown cryptography is prohibited.",
          "Deprecated algorithms and protocol versions are retired on a schedule. Until the retirement is complete, each one is tracked as a risk with an owner and a date.",
        ],
      },
      {
        heading: "Encryption in transit",
        body: [
          "Restricted and confidential information is encrypted whenever it crosses a network, including internal networks that carry it between services. Public web properties enforce a current minimum TLS version, redirect plain HTTP to HTTPS, and present certificates issued by a trusted authority.",
          "Account data sent over open, public networks is protected with strong cryptography and with trusted keys and certificates.",
        ],
      },
      {
        heading: "Encryption at rest",
        body: [
          "Restricted information is encrypted wherever it is stored, including databases, object storage, backups, laptops, and removable media. Full disk encryption is required on every company laptop and phone.",
          "Account data is rendered unreadable anywhere it is stored, using strong cryptography, truncation, masking, or tokenization, so that a copy of the storage alone does not reveal it.",
        ],
      },
      {
        heading: "Key management",
        body: [
          "Keys are generated with approved methods and sufficient randomness, held in a managed key service or hardware security module, and kept apart from the data they protect. Keys never live in source code, configuration files, tickets, or chat.",
          "Access to keys is limited to the fewest people and services that need it, and administrative use of keys is logged. Keys are rotated on a defined schedule, immediately after a suspected compromise, and when a person who had access leaves.",
          "Retired keys are destroyed or archived under a recorded procedure. Where a key is split between custodians, no single person can reconstruct it alone.",
        ],
      },
      {
        heading: "Certificates",
        body: [
          "Certificates are inventoried with an owner and an expiry date, and renewed before they lapse. Private keys are never sent by email or chat, and a certificate is replaced as soon as its private key may have been exposed.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "secure-development",
    name: "Secure Development Policy",
    category: "Engineering",
    summary: "How software is designed, written, reviewed, tested, and released so that security is built in rather than bolted on.",
    frameworks: ["SOC 2", "PCI DSS 4.0.1"],
    criteria: { soc2: ["CC8.1"], pci: ["6.2.1", "6.2.2", "6.2.3", "6.3.2"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "Software that ships with preventable flaws creates incidents. This policy builds security into how {{companyName}} designs, writes, reviews, and releases software, so that fixing a flaw is cheaper than explaining it.",
        ],
      },
      scopeSection("bespoke or custom software, infrastructure as code, and the pipelines that build and deploy them"),
      {
        heading: "Design",
        body: [
          "A new feature or a significant change that touches authentication, authorization, customer data, or payment flows gets a short design review that names the threats considered and the controls chosen. Security requirements are written down with the feature rather than added afterwards.",
        ],
      },
      {
        heading: "Coding standards and training",
        body: [
          "Developers follow the secure coding guidance that {{securityOfficer}} maintains. It covers input validation, output encoding, authentication and session handling, error handling, secrets management, and the safe use of dependencies. Secrets are never committed to a repository.",
          "People who write bespoke or custom software complete secure development training at least once every twelve months, and the training reflects the languages and frameworks they actually use.",
        ],
      },
      {
        heading: "Review and testing",
        body: [
          "Every change is reviewed by a competent person other than its author before it reaches production, and the review considers security as well as function. Where the change handles sensitive flows, the reviewer is someone who knows the relevant weaknesses.",
          "Automated tests, static analysis, and dependency scanning run on every change. A finding above the agreed severity blocks release until it is fixed or an exception is approved by {{securityOfficer}}.",
          "Production data is not used in development or test environments unless it has been masked, and test accounts and keys are removed before release.",
        ],
      },
      {
        heading: "Third party and open source components",
        body: [
          "An inventory of the third party and open source components in each product is maintained, ideally generated by the build, so that a newly disclosed vulnerability can be traced to every product it affects within a day.",
          "Components are kept patched under the Vulnerability Management Policy, and unmaintained components are replaced on a plan.",
        ],
      },
      {
        heading: "Build and release",
        body: [
          "Releases follow the Change Management Policy. Builds are produced by the pipeline from reviewed source and not from a developer's machine, and the pipeline's own credentials and permissions are scoped narrowly and reviewed {{reviewCadence}}.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "logging-monitoring",
    name: "Logging and Monitoring Policy",
    category: "Operations",
    summary: "What is recorded, how logs are protected, who reviews them, and how long they are kept.",
    frameworks: ["SOC 2", "PCI DSS 4.0.1"],
    criteria: { soc2: ["CC7.2"], pci: ["10.2.1", "10.2.2", "10.3.2", "10.4.1", "10.5.1", "10.6.1"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "Logs are how {{companyName}} learns what happened and how it notices that something is wrong. This policy sets what is recorded, how the records are protected, who looks at them, and how long they are kept.",
        ],
      },
      scopeSection("production systems, cloud accounts, identity providers, and applications that handle company or customer data"),
      {
        heading: "What is logged",
        body: [
          "Audit logging is enabled and kept active on every in-scope system. At a minimum it records sign-in and sign-out, failed authentication, changes to accounts and privileges, administrative actions, access to restricted data, changes to the logging configuration itself, and errors that suggest an attack.",
          "Each entry records the identity involved, the type of event, the date and time, whether it succeeded or failed, where it originated, and the resource affected.",
        ],
      },
      {
        heading: "Protecting logs",
        body: [
          "Logs are sent to a central, access controlled store that the administrators of the source systems cannot alter. Read access follows least privilege, and write-once or integrity controls protect the records from modification.",
          "Credentials, full account numbers, and secrets are never written to logs. Logs that contain restricted information are classified and handled accordingly.",
        ],
      },
      {
        heading: "Time synchronization",
        body: [
          "System clocks are synchronized to trusted time sources, so that events recorded on different systems can be placed in a reliable order during an investigation.",
        ],
      },
      {
        heading: "Monitoring and review",
        body: [
          "Security relevant logs are reviewed at least daily, using automated alerting wherever possible so that anomalies surface without relying on a person to read raw output. Alert rules cover repeated failed sign-ins, privileged account use outside normal patterns, disabled security tooling, unexpected infrastructure changes, and activity from unusual locations.",
          "Every alert is triaged and the outcome is recorded. An alert that indicates a real event is handled under the Incident Response Policy. Alert rules are reviewed {{reviewCadence}} and after every incident to remove noise and close gaps.",
        ],
      },
      {
        heading: "Retention",
        body: [
          "Audit log history is kept for at least twelve months, and the most recent three months are immediately available for analysis. A contract or the law of {{jurisdiction}} may require longer, and the longer period then applies. Deletion at the end of the period is automatic and recorded.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "vulnerability-management",
    name: "Vulnerability Management Policy",
    category: "Operations",
    summary: "How weaknesses in systems and software are found, ranked, fixed within set timeframes, and tested for by independent parties.",
    frameworks: ["SOC 2", "PCI DSS 4.0.1"],
    criteria: { soc2: ["CC7.1"], pci: ["6.3.1", "6.3.3", "11.3.1", "11.3.2", "11.4.2", "11.4.3"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "Attackers use known weaknesses long after fixes exist. This policy sets how {{companyName}} finds weaknesses in its systems and software, ranks them, and closes them within a time that matches the danger.",
        ],
      },
      scopeSection("systems, applications, devices, and third party components that the company runs or ships"),
      {
        heading: "Finding vulnerabilities",
        body: [
          "Weaknesses are found through authenticated internal scans at least once every three months, external scans of internet facing systems at least once every three months, dependency and container image scanning on every build, monitoring of cloud configuration, vendor advisories, penetration test findings, and reports from outside researchers.",
          "Where payment card data is handled, external scans are run by an approved scanning vendor and repeated until a passing result is obtained.",
          "New systems are scanned before they enter service, and affected systems are rescanned after a significant change, because a change in configuration can introduce a weakness that was not there before.",
        ],
      },
      {
        heading: "Ranking",
        body: [
          "Each finding is ranked with a recognized severity score, adjusted for exposure to the internet, availability of a working exploit, and the sensitivity of the data on the affected system. Every finding is recorded with an owner, a severity, and a due date.",
        ],
      },
      {
        heading: "Remediation targets",
        body: [
          "Critical findings are fixed or mitigated within seven days, high findings within thirty days, medium findings within ninety days, and low findings at the next planned maintenance. Critical and high security patches for system components are installed within one month of release at the latest.",
          "A finding that cannot be closed in time needs an exception approved by {{securityOfficer}}. The exception records the compensating control and an expiry date, and it does not renew on its own.",
        ],
      },
      {
        heading: "Penetration testing",
        body: [
          "Penetration tests of the internal environment, the external environment, and the main application are performed at least once every twelve months and after any significant change. A qualified tester who is organizationally independent of the systems under test carries them out.",
          "Exploitable findings are fixed and retested, and the test report and the retest evidence are retained.",
        ],
      },
      {
        heading: "Reporting",
        body: [
          "{{securityOfficer}} reports open findings by severity and age to leadership at least {{reviewCadence}}. A finding that has outlived its target is escalated to the owner's management and tracked as a risk.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "physical-security",
    name: "Physical Security Policy",
    category: "Operations",
    summary: "How access to offices, hosted infrastructure, equipment, and storage media is restricted, recorded, and reviewed.",
    frameworks: ["SOC 2", "PCI DSS 4.0.1"],
    criteria: { soc2: ["CC6.4"], pci: ["9.2.1", "9.3.1", "9.4.1"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "Technical controls mean little if someone can walk out with the server or the laptop. This policy sets how {{companyName}} restricts physical access to its facilities and to the equipment and information inside them.",
        ],
      },
      scopeSection("company offices, shared workspaces, data center space, and equipment that holds company or customer information"),
      {
        heading: "Facilities",
        body: [
          "Entry to company premises is controlled by badges, keys, or an equivalent means issued to named individuals. Physical access is granted on business need, removed on the day a person leaves or changes role, and reviewed at least {{reviewCadence}}.",
          "Rooms holding network equipment, servers, or stored media are kept locked and open only to the people who need them. A lost badge or key is reported at once and deactivated.",
        ],
      },
      {
        heading: "Visitors",
        body: [
          "Visitors sign in, show identification, wear a visible visitor badge, and are escorted in any area that holds restricted information or critical equipment. Visitor logs are kept for at least three months, or longer where the law of {{jurisdiction}} requires.",
        ],
      },
      {
        heading: "Hosted infrastructure",
        body: [
          "Production systems run in facilities operated by cloud and hosting providers. {{companyName}} relies on the provider's physical controls and verifies that reliance each year by reviewing the provider's current independent assurance report, recording any gaps under the Vendor Management Policy.",
          "Company staff do not hold physical access to those facilities unless the arrangement is documented and approved by {{securityOfficer}}.",
        ],
      },
      {
        heading: "Equipment and media",
        body: [
          "Laptops, phones, and removable media stay with their user or are locked away when unattended, and screens lock automatically after a short idle period.",
          "Media and paper records that contain restricted information are stored in locked containers, moved only by approved means, and destroyed when they are no longer required.",
        ],
      },
      {
        heading: "Working away from the office",
        body: [
          "People who work from home or in public places keep devices and documents out of sight and reach of others, avoid discussing restricted information where it can be overheard, and never leave equipment unattended in a vehicle.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "hr-security",
    name: "Human Resources Security Policy",
    category: "People",
    summary: "Screening, onboarding, development, accountability, and offboarding of the people who run and protect the company.",
    frameworks: ["SOC 2", "PCI DSS 4.0.1"],
    criteria: { soc2: ["CC1.4", "CC1.5"], pci: ["12.7.1"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "People are the most common route to an incident and the strongest control when they are hired well, trained, and held to clear expectations. This policy sets how {{companyName}} brings people on, develops them, and ends their access when they leave.",
        ],
      },
      scopeSection("personnel records and the personal information of candidates and staff"),
      {
        heading: "Before hiring",
        body: [
          "Roles that handle restricted information or hold administrative access have written responsibilities and the competencies they require. Candidates for those roles are screened before they start, to the extent the law of {{jurisdiction}} allows, with identity verification, employment history, and a background check proportionate to the role.",
          "An offer for such a role is conditional on satisfactory screening results.",
        ],
      },
      {
        heading: "Onboarding",
        body: [
          "New personnel sign confidentiality terms and acknowledge the Code of Conduct and the security policies that apply to their role before they receive access to restricted information. Access is provisioned under the Access Control Policy, and no broader than the role requires.",
          "Security awareness training is part of onboarding and follows the Security Awareness Training Policy.",
        ],
      },
      {
        heading: "Expectations and development",
        body: [
          "Managers set expectations at the start of a role, and review performance and development needs with each person at least once a year. People receive the training and mentoring their role requires.",
          "The company tracks the skills its security program depends on, so that a departure does not leave a control without a competent owner. Key roles have a named person who can step in.",
        ],
      },
      {
        heading: "Accountability",
        body: [
          "Each person is accountable for the responsibilities of their role. A breach of policy is investigated fairly, with the facts and the person's account recorded. Consequences are proportionate and applied consistently, up to termination, regardless of seniority.",
          "Performance targets balance results against conduct, so that no one is pressured to bypass a control in order to hit a number.",
        ],
      },
      {
        heading: "Role changes and leaving",
        body: [
          "Managers notify {{contactEmail}} of a departure or role change before the effective date wherever possible. Access is removed within one business day of departure, company assets are returned, and credentials or shared secrets the person knew are rotated.",
          "The person is reminded of their continuing confidentiality obligations. Removal of access is verified against the identity provider and key systems, and the evidence is kept.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "code-of-conduct",
    name: "Code of Conduct",
    category: "People",
    summary: "The standards of honesty, fairness, and care expected of everyone, and how to raise a concern without fear of retaliation.",
    frameworks: ["SOC 2"],
    criteria: { soc2: ["CC1.1"], pci: [] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "How {{companyName}} behaves matters as much as what it builds. This code sets the standards of honesty, fairness, and care that everyone in scope is expected to meet, and says what to do when something looks wrong.",
        ],
      },
      scopeSection("company business, customers, or the data entrusted to the company"),
      {
        heading: "Our standards",
        body: [
          "Act honestly and in good faith with customers, colleagues, partners, and regulators. Do not misrepresent products, results, or the company's security posture, including in questionnaires, reports, and audits.",
          "Treat people with respect. Harassment, discrimination, bullying, and retaliation are not tolerated.",
          "Keep confidential information confidential, use customer data only for the purpose it was given, and respect the intellectual property of others. Follow the law of {{jurisdiction}} and every other law that applies where {{companyName}} does business.",
        ],
      },
      {
        heading: "Conflicts of interest and gifts",
        body: [
          "Disclose any personal, financial, or family interest that could influence, or appear to influence, a business decision. Do not offer or accept gifts, entertainment, or favors that could compromise judgment, and decline or declare anything above a modest value to {{securityOfficer}}.",
        ],
      },
      {
        heading: "Leadership responsibilities",
        body: [
          "Leaders set the tone through their own conduct, make clear that a result never justifies breaking a rule, and respond promptly and fairly when a concern is raised.",
          "Leadership reviews whether this code is understood and followed at least {{reviewCadence}}, and acts on what it learns.",
        ],
      },
      {
        heading: "Raising concerns",
        body: [
          "Anyone who sees or suspects a breach of this code, a legal violation, or a security problem should report it to their manager or to {{contactEmail}}. Reports may be made confidentially.",
          "{{companyName}} does not tolerate retaliation against a person who reports in good faith or takes part in an investigation. Reports are investigated promptly by someone without a conflict, and the outcome is recorded.",
        ],
      },
      {
        heading: "Acknowledgment and consequences",
        body: [
          "Everyone in scope acknowledges this code when they join and again when it changes materially. A breach may lead to disciplinary action up to termination and, where the law of {{jurisdiction}} requires, a report to the authorities.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "backup",
    name: "Backup Policy",
    category: "Resilience",
    summary: "What is backed up, how backups are protected from loss and tampering, and the restore tests that show they work.",
    frameworks: ["SOC 2"],
    criteria: { soc2: ["A1.2", "A1.3"], pci: [] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "A backup is only useful if it exists, is intact, and can be restored in time. This policy sets how {{companyName}} protects the data behind its critical services and proves that it can bring that data back.",
        ],
      },
      scopeSection("production data stores, configuration, source code, and the systems that hold them"),
      {
        heading: "What is backed up and how often",
        body: [
          "Data for every critical service is backed up on a schedule that meets the service's recovery point objective, as set in the Business Continuity and Disaster Recovery Policy.",
          "Configuration, infrastructure definitions, and source code are backed up or versioned so that an environment can be rebuilt and not only its data restored. Backup coverage is recorded in the asset inventory so that a new system is not missed.",
        ],
      },
      {
        heading: "Protecting backups",
        body: [
          "Backups are encrypted in transit and at rest. Backup storage is separate from the primary environment, in a different account, region, or provider, and at least one copy is protected from deletion or alteration, for example by immutability or offline storage.",
          "A ransomware event or a compromised administrator account must not be able to destroy both the live data and every backup. Access to backups is limited to a small named group and is logged.",
        ],
      },
      {
        heading: "Monitoring",
        body: [
          "Backup jobs report success or failure to the operations team. A failed or missing backup raises an alert that is handled the same working day, and repeated failures are treated as an incident.",
        ],
      },
      {
        heading: "Restore testing",
        body: [
          "A restore is tested for each critical service at least {{reviewCadence}}. The restore is performed into an isolated environment, checked for completeness and integrity, and timed against the recovery time objective.",
          "Each test records what was restored, who performed it, how long it took, what failed, and the follow up actions with owners and dates. A backup that has never been restored is treated as unproven.",
        ],
      },
      {
        heading: "Retention and disposal",
        body: [
          "Backups are kept for the retention period documented for the system they protect and are destroyed with the same rigor as the original data when that period ends. A deletion that {{companyName}} owes a person under a privacy obligation is reflected in backups within the cycle the retention schedule states.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "privacy-notice",
    name: "Privacy Notice and Data Subject Request Procedure",
    category: "Privacy",
    summary: "What the privacy notice must say, and how requests to access, correct, or delete personal information are verified and answered.",
    frameworks: ["SOC 2"],
    criteria: { soc2: ["P1.1", "P5.1", "P5.2"], pci: [] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "People who give {{companyName}} their personal information are entitled to know what is done with it and to ask for it to be seen, corrected, or removed. This policy sets what the privacy notice must say and how requests from individuals are handled.",
        ],
      },
      scopeSection("personal information about customers and their users, website visitors, applicants, and personnel"),
      {
        heading: "Privacy notice",
        body: [
          "{{companyName}} publishes a privacy notice in plain language on its website and wherever personal information is collected. The notice states what is collected and how, why it is used, who it is shared with and why, where it is stored, how long it is kept, the choices people have, how to exercise their rights, and how to reach {{companyName}} at {{contactEmail}}.",
          "The notice describes what the company actually does. Before a new use of personal information or a new category of recipient begins, the notice is updated, and affected people are told in advance where the law of {{jurisdiction}} requires it. Earlier versions are archived with their effective dates, and the notice is reviewed {{reviewCadence}}.",
        ],
      },
      {
        heading: "Receiving a request",
        body: [
          "People may ask to access, correct, delete, or receive a copy of their personal information, and to object to or restrict certain uses, to the extent the law of {{jurisdiction}} gives them those rights. Requests can be made by email to {{contactEmail}} or through the product.",
          "Any person who receives a request forwards it to that address the same working day. Each request is logged with the date received, the requester, the type of request, and the due date.",
        ],
      },
      {
        heading: "Verifying identity",
        body: [
          "Before releasing or changing anything, {{companyName}} verifies that the requester is the person the information concerns, or an authorized agent, using information it already holds rather than collecting more than it needs. A request that cannot be verified is declined with an explanation and a way to try again.",
          "Information about one person is never released in response to a request made about someone else.",
        ],
      },
      {
        heading: "Fulfilling the request",
        body: [
          "The privacy owner locates the person's information across production systems, support tools, analytics, backups within the retention cycle, and vendors that process it for {{companyName}}. An access request is answered with the information held and its sources, in a common electronic format.",
          "A correction is made in the source systems and passed to the vendors and other recipients that received the information, unless that is impossible or disproportionate, in which case the reason is recorded. A deletion is carried out unless a legal obligation or an overriding interest requires retention, and the reason for any retention is explained to the person.",
        ],
      },
      {
        heading: "Timing and refusals",
        body: [
          "Requests are answered within the period the law of {{jurisdiction}} sets, and within thirty days where it sets none. If more time is needed, the person is told why and when to expect an answer.",
          "A refusal states the reason and, where the law provides for it, how to complain to a regulator. Answering a request is free of charge unless the law of {{jurisdiction}} allows a fee.",
        ],
      },
      {
        heading: "Records",
        body: [
          "The request log, the identity checks, the actions taken, the response sent, and each version of the notice are retained as evidence that the procedure operates. The log is reviewed {{reviewCadence}} for late or repeated requests that point to a gap in the process.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "network-security",
    name: "Network Security Policy",
    category: "Operations",
    summary: "How networks are segmented, how firewall and security group rules are set and reviewed, and how remote and wireless access is controlled.",
    frameworks: ["SOC 2", "PCI DSS 4.0.1"],
    criteria: { soc2: ["CC6.1", "CC6.6"], pci: ["1.2.1", "1.2.7", "1.3.1", "1.3.2"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "A flat network turns one compromised machine into a compromised company. This policy sets how {{companyName}} divides its networks, controls what crosses between them, and limits what can be reached from outside.",
        ],
      },
      scopeSection("company networks, cloud network configuration, firewalls, security groups, and remote access services"),
      {
        heading: "Segmentation",
        body: [
          "Networks are divided into zones so that a compromise in one place does not reach everything. Production is separated from corporate and development networks. Environments that store, process, or transmit regulated or payment card data are separated from all others, and the separation is validated by testing at least once a year.",
        ],
      },
      {
        heading: "Rules and configuration standards",
        body: [
          "Firewalls, security groups, and other network security controls follow written configuration standards. Rules deny traffic by default and allow only traffic that has a documented business reason, an owner, and a named service or port.",
          "Inbound and outbound traffic to and from regulated environments is limited to what is necessary, and all other traffic is specifically denied.",
          "Rule sets are reviewed at least every six months, and rules that are unused, overly broad, or ownerless are removed. Changes to rules follow the Change Management Policy.",
        ],
      },
      {
        heading: "Remote access",
        body: [
          "Remote access to internal systems goes through approved gateways or access services, requires multi-factor authentication, and uses encrypted connections. Administrative interfaces are not exposed to the public internet.",
        ],
      },
      {
        heading: "Wireless and guest networks",
        body: [
          "Company wireless networks use strong encryption and individual authentication where supported. Guest networks and personal devices are placed where they cannot reach production or corporate systems, and unmanaged access points are removed when found.",
        ],
      },
      {
        heading: "Exposed services",
        body: [
          "Only services with a business need are exposed to the internet. The list of exposed services is reviewed {{reviewCadence}}. Publicly reachable systems sit behind protective controls such as a web application firewall and denial of service protection where the risk warrants, and insecure protocols are disabled or replaced.",
        ],
      },
      approvalSection,
    ],
  },
  {
    id: "security-awareness",
    name: "Security Awareness Training Policy",
    category: "People",
    summary: "Who is trained, on what, and how often, and how personnel are kept informed of changes to policy and threats.",
    frameworks: ["SOC 2", "PCI DSS 4.0.1"],
    criteria: { soc2: ["CC1.4", "CC2.2"], pci: ["12.6.1", "12.6.2", "12.6.3", "12.6.3.1"] },
    sections: [
      {
        heading: "Purpose",
        body: [
          "Controls work only when the people operating them know why they exist. This policy sets how {{companyName}} gives everyone the knowledge to protect company and customer information in the work they actually do.",
        ],
      },
      scopeSection("company information and systems"),
      {
        heading: "The program",
        body: [
          "{{securityOfficer}} runs the security awareness program. It is reviewed at least once every twelve months and updated for new threats, new tools, incidents, and the questions people ask.",
        ],
      },
      {
        heading: "Who is trained and when",
        body: [
          "Every person in scope completes security awareness training when they join, before they receive access to restricted information, and at least once every twelve months after that. Developers and administrators receive additional role specific training, such as secure coding for engineers and incident handling for responders.",
          "Completion is tracked for each person. Overdue training is escalated to the person's manager, and access may be restricted if it stays overdue.",
        ],
      },
      {
        heading: "Content",
        body: [
          "Training covers the policies that apply to the person, acceptable use, protecting accounts and devices, recognizing phishing and other social engineering, handling and classifying information, reporting an incident, the risks of unapproved tools including AI services, and physical security when working away from the office.",
          "Examples come from the company's own work and from recent threats rather than from generic material.",
        ],
      },
      {
        heading: "Practice exercises",
        body: [
          "{{companyName}} runs simulated phishing and social engineering exercises on a schedule that {{securityOfficer}} sets. The aim is to teach, not to punish: people who report a simulation are recognized, and people who fall for one receive prompt coaching. Results are used to find themes and are not published by name.",
        ],
      },
      {
        heading: "Keeping people informed",
        body: [
          "Between training cycles, the security owner tells personnel about changes to policy, threats that are relevant to the company, and lessons from incidents, through channels people actually read. Material policy changes are acknowledged.",
          "Everyone knows how to reach {{contactEmail}} to report a concern, and knows that reporting in good faith is expected.",
        ],
      },
      {
        heading: "Evidence",
        body: [
          "Training content, attendance and completion records, assessment results, and exercise outcomes are retained as evidence that the program operates.",
        ],
      },
      approvalSection,
    ],
  },
];

export const policyTemplateCategories = Array.from(new Set(policyTemplates.map(template => template.category))).sort();

/** Splits body text into literal spans and variable slots for rendering. */
export function tokenizePolicyText(text: string): Array<{ kind: "text"; value: string } | { kind: "variable"; id: PolicyVariableId }> {
  const parts: Array<{ kind: "text"; value: string } | { kind: "variable"; id: PolicyVariableId }> = [];
  const pattern = /\{\{(\w+)\}\}/g;
  let cursor = 0;
  let match = pattern.exec(text);
  while (match) {
    if (match.index > cursor) parts.push({ kind: "text", value: text.slice(cursor, match.index) });
    parts.push({ kind: "variable", id: match[1] as PolicyVariableId });
    cursor = match.index + match[0].length;
    match = pattern.exec(text);
  }
  if (cursor < text.length) parts.push({ kind: "text", value: text.slice(cursor) });
  return parts;
}

/** Variable ids actually referenced by a template, in first-use order. */
export function templateVariables(template: PolicyTemplate): PolicyVariableId[] {
  const seen: PolicyVariableId[] = [];
  for (const section of template.sections) {
    for (const paragraph of [section.heading, ...section.body]) {
      for (const part of tokenizePolicyText(paragraph)) {
        if (part.kind === "variable" && !seen.includes(part.id)) seen.push(part.id);
      }
    }
  }
  return seen;
}

/** Renders a template to plain text for copy and download. */
export function renderPolicyText(template: PolicyTemplate, values: Partial<Record<PolicyVariableId, string>>): string {
  const fill = (text: string) => tokenizePolicyText(text)
    .map(part => part.kind === "text" ? part.value : (values[part.id]?.trim() || `[${labelFor(part.id)} not set]`))
    .join("");
  const lines = [fill(template.name).toUpperCase(), ""];
  for (const section of template.sections) {
    lines.push(fill(section.heading).toUpperCase(), "");
    for (const paragraph of section.body) lines.push(fill(paragraph), "");
  }
  return lines.join("\n").trimEnd() + "\n";
}

function labelFor(id: PolicyVariableId): string {
  return policyVariables.find(variable => variable.id === id)?.label ?? id;
}
