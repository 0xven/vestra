/**
 * Written SOC 2 guides for the knowledge base.
 *
 * Every paragraph is original Vestra prose. The AICPA's criteria, points of
 * focus, and description criteria are copyrighted, so these articles paraphrase
 * and explain them and never quote the standard. Read the AICPA publications for
 * exact wording. Nothing here says that an organization is "certified": SOC 2 is
 * an attestation report, and the articles use "ready for", "in observation", and
 * "report issued".
 */

export interface GuideLink {
  label: string;
  to: string;
}

export interface GuideArticle {
  id: string;
  title: string;
  /** Short topic label shown above the title and searched with it. */
  topic: string;
  /** One or two sentences shown on the card. */
  summary: string;
  /** The full article, one paragraph per entry. */
  body: string[];
  /** Where in Vestra this topic is worked on. */
  links?: GuideLink[];
}

export const soc2Articles: GuideArticle[] = [
  {
    id: "guide-soc2-attestation",
    title: "SOC 2 is an attestation report, not a certification",
    topic: "SOC 2 basics",
    summary: "An independent CPA firm examines your system description and controls and issues an opinion. There is no certificate, so describe your stage plainly.",
    body: [
      "SOC 2 is not a certification and it is not a pass or fail test. An independent CPA firm examines management's description of a system and the controls that management says operate within it, then issues a report with its opinion and the results of its tests. What an organization holds is a report, not a certificate.",
      "The opinion can be unqualified, qualified, adverse, or a disclaimer, and an unqualified opinion can still list exceptions that the auditor found while testing. Customers read the whole report: the description, the opinion, the controls tested, the results, and management's responses.",
      "Say what is true for your stage. Preparing for a SOC 2 examination, in a Type 2 observation period that runs through a stated date, and SOC 2 Type 2 report issued for a stated period are all accurate. Name the categories covered and the period, and name the auditor when asked.",
      "Vestra uses the same plain terms: ready for, in observation, and report issued. Its readiness percentages are internal management information about your own records. Do not present them to customers or auditors as an audit result.",
    ],
    links: [{ label: "SOC 2 program", to: "/soc2" }],
  },
  {
    id: "guide-soc2-categories",
    title: "The five trust services categories, and which one is required",
    topic: "Categories",
    summary: "A SOC 2 report always covers security. Availability, processing integrity, confidentiality, and privacy are added only when your commitments to customers call for them.",
    body: [
      "The trust services criteria are organized into five categories. Security is the only one that every SOC 2 report must include. The other four are optional, and a report covers exactly the categories that management chooses to put in scope.",
      "Security asks whether the system is protected against unauthorized access, both logical and physical, and against unauthorized disclosure and damage that could compromise the other categories. Its criteria are the common criteria, CC1 to CC9, which is why they appear in every report.",
      "Availability asks whether the system can be operated and used as committed or agreed. Choose it when customers rely on uptime, recovery objectives, or capacity commitments that you state in contracts or service levels.",
      "Processing integrity asks whether processing is complete, valid, accurate, timely, and authorized. It suits services that calculate, transform, or move data on a customer's behalf, where a wrong result is itself the harm.",
      "Confidentiality covers information that has been designated confidential, from how it is identified and protected to how it is disposed of. Choose it when customers entrust you with business secrets or data under a confidentiality commitment.",
      "Privacy covers personal information about individuals: notice, choice, collection, use and retention, access, disclosure, quality, and monitoring. It is the largest optional category, and it applies to personal information rather than to confidential business data in general.",
      "Choose categories from your commitments, not from a wish to look thorough. Each added category brings criteria that the auditor must test, which adds work and adds ways to receive an exception. A category that is out of scope is not a gap in the report, and Vestra does not count it as one. The SOC 2 program page records the categories in scope, and security is always on.",
    ],
    links: [{ label: "SOC 2 program", to: "/soc2" }],
  },
  {
    id: "guide-soc2-criteria",
    title: "The 61 criteria and how they are organized",
    topic: "Criteria",
    summary: "There are 61 criteria: 33 common criteria in nine groups, then 3 for availability, 2 for confidentiality, 5 for processing integrity, and 18 for privacy.",
    body: [
      "The 2017 trust services criteria, with the revised points of focus published in 2022, contain 61 criteria. Each has an identifier made of a letter group and a number, such as CC6.1 or A1.2. The identifier is how auditors, reports, and Vestra refer to it.",
      "The common criteria, CC1.1 to CC9.2, number 33 and make up the security category. They are required in every SOC 2 report. The additional criteria are A1.1 to A1.3 for availability (3), C1.1 and C1.2 for confidentiality (2), PI1.1 to PI1.5 for processing integrity (5), and P1.1 to P8.1 for privacy (18).",
      "CC1 to CC5 restate the 17 principles of the COSO 2013 internal control framework. CC1 is the control environment (principles 1 to 5), CC2 is communication and information (principles 13 to 15), CC3 is risk assessment (principles 6 to 9), CC4 is monitoring activities (principles 16 and 17), and CC5 is control activities (principles 10 to 12). They describe how an organization governs itself, so most of the evidence is policies, decisions, and management review rather than system settings.",
      "CC6 to CC9 carry the operational weight. CC6 covers logical and physical access, from registering and removing users to restricting physical entry, protecting data in transit, and stopping malicious software. CC7 covers system operations: finding vulnerabilities and anomalies, evaluating and responding to security incidents, and recovering from them. CC8 covers change management. CC9 covers risk mitigation, including business disruption and vendors and business partners.",
      "A criterion states an objective, not a control. Your controls are what you do to meet it, and one control often supports several criteria. In Vestra each criterion is a catalog control, so you can see which policies, evidence, checks, and monitors support it. The summaries are original paraphrases written for navigation. The criteria are copyrighted by the AICPA, so read the official publication for exact wording.",
    ],
    links: [
      { label: "SOC 2 controls", to: "/controls?framework=soc2" },
      { label: "SOC 2 program", to: "/soc2" },
    ],
  },
  {
    id: "guide-soc2-type-1-type-2",
    title: "Type 1 and Type 2 reports, and the observation period",
    topic: "Report types",
    summary: "A Type 1 report speaks to the design of controls on one date. A Type 2 report also tests whether they operated over a period, usually three to twelve months.",
    body: [
      "Both report types contain management's description of the system, management's assertion, and the auditor's opinion. They differ in what the auditor tests. A Type 1 report gives an opinion on whether the description is fairly presented and the controls are suitably designed as of a single date. A Type 2 report gives an opinion on the same two things across a period, and also on whether the controls operated effectively throughout it.",
      "The period of a Type 2 report is the observation period. It is typically three to twelve months. A first report often uses a shorter period, and later reports usually cover a full year so that one report follows the next without a gap.",
      "During the observation period the controls have to run and leave evidence: access reviews are performed, changes are approved, incidents are logged, exercises are held. The auditor samples that evidence, so anything you want to count must be dated inside the period. A control that starts late covers only the later part of the period, and a control that stops operating for a while can produce an exception.",
      "Customers who review vendor risk usually prefer a Type 2 report, because it shows controls working over time. A Type 1 report is a reasonable first step when you need something to show soon, but it is weaker assurance and many customers will ask for a Type 2 afterwards.",
      "The SOC 2 program page records the report type, the as-of date for a Type 1 report or the period start and end for a Type 2 report, and the program status.",
    ],
    links: [{ label: "SOC 2 program", to: "/soc2" }],
  },
  {
    id: "guide-soc2-points-of-focus",
    title: "Points of focus are guidance, not a checklist",
    topic: "Points of focus",
    summary: "Points of focus help you design controls and help an auditor judge them. They are not requirements to be ticked off one by one.",
    body: [
      "Each trust services criterion is followed by points of focus. They describe characteristics that well designed controls for that criterion often have. They are meant to help management design, implement, and operate controls, and to help an auditor evaluate them. The 2022 revision updated many of them without changing the criteria.",
      "Points of focus are not requirements. The standard does not say that every point of focus must be addressed, and it does not say that addressing all of them is enough. Whether a criterion is met is a judgment about the controls as a whole, made by the auditor in light of your system, your commitments, and your risks.",
      "Two consequences follow. A point of focus that does not fit your system can be left unaddressed, as long as you can explain why. And a checklist built from points of focus can still miss the risk that matters. Controls designed from your own risks usually meet a criterion better than a mapping built to cover a list.",
      "Vestra's SOC 2 catalog carries short original paraphrases of the points of focus for each criterion, as prompts while you design controls. They are not a score. Readiness is computed from control state and not from how many prompts have text against them, and an auditor decides whether a criterion is met.",
    ],
    links: [{ label: "SOC 2 controls", to: "/controls?framework=soc2" }],
  },
  {
    id: "guide-soc2-dc-200",
    title: "DC 200 and the nine description criteria",
    topic: "System description",
    summary: "The system description in a SOC 2 report is evaluated against nine description criteria, DC1 to DC9, set out in the AICPA's DC section 200.",
    body: [
      "Every SOC 2 report contains management's description of the system. The description is evaluated against a standard separate from the trust services criteria: DC section 200, the description criteria for a service organization's system, which has nine criteria numbered DC1 to DC9. The current text is the 2018 criteria with revised implementation guidance from 2022.",
      "In short, DC1 covers the types of services provided and DC2 covers the principal service commitments and system requirements. DC3 covers the components of the system: infrastructure, software, people, procedures, and data. DC4 covers system incidents that came from control failures or significantly affected the commitments, with their nature, timing, extent, and how they were resolved. DC5 covers the applicable criteria and the controls that address them.",
      "DC6 covers the controls that you assumed your customers would operate, known as complementary user entity controls. DC7 covers subservice organizations whose controls are needed to meet your commitments, such as a cloud host. DC8 covers any applicable criterion that does not apply to the system, with the reason. DC9 covers significant changes to the system and controls that matter to the commitments.",
      "Management is responsible for the description, not the auditor. The auditor evaluates whether it is fairly presented, and a description that is vague, overstated, or out of date can draw a finding even when every control works. Write it from what you actually do, record changes as they happen, and ask the people who run each part of the system to review the section about it.",
      "The system description page holds one section for each of DC1 to DC9 with draft, in review, and approved states, and the person who last edited a section cannot approve it. Complementary user entity controls and subservice organizations are kept as registers behind DC6 and DC7, DC8 is derived from the categories and criteria you mark out of scope, and the whole description can be exported as Markdown.",
    ],
    links: [{ label: "System description", to: "/soc2/system-description" }],
  },
  {
    id: "guide-soc2-cuecs",
    title: "Complementary user entity controls",
    topic: "System description",
    summary: "CUECs are controls a service organization assumes its customers operate. They belong in the description, and customers are expected to check them.",
    body: [
      "A service organization can design its controls on the assumption that customers will do certain things on their side. Those assumed customer controls are complementary user entity controls, or CUECs. Typical examples are that customers manage their own user accounts and remove leavers promptly, keep their credentials and keys confidential, review the output they receive for accuracy, and report suspected security events.",
      "A CUEC is worth listing only when the commitments cannot be met without it. If the service would still meet its commitments when a customer ignores the assumption, it is guidance and not a CUEC. A long list of generic CUECs makes the report harder to use and does not protect you.",
      "The list appears in the system description under DC6, and the criteria each one supports are usually named. Customers and their own auditors use it to confirm that they perform each control. The auditor does not test them, because they operate at the customer and outside your system.",
      "Write each CUEC as an observable action by the customer, in plain language, tied to the criterion it helps meet. Review the list whenever the product changes, because a new feature often adds a new assumption about the customer.",
      "Vestra keeps complementary user entity controls as a register on the system description page, and the register feeds the DC6 section.",
    ],
    links: [{ label: "System description", to: "/soc2/system-description" }],
  },
  {
    id: "guide-soc2-subservice-organizations",
    title: "Subservice organizations: carve-out and inclusive methods",
    topic: "System description",
    summary: "When a vendor's controls are needed to meet your commitments, the report either leaves them out and states what you expect of them, or includes them so they are tested.",
    body: [
      "A subservice organization is a vendor that performs a function within the service organization's system, where the vendor's controls are needed together with your own to meet your commitments. A cloud provider that runs the production environment is the usual example. A vendor that supplies something unrelated to delivering the service is not a subservice organization, although it still matters for vendor risk management.",
      "A report handles each subservice organization with one of two methods. Under the carve-out method, the description names the subservice organization and the services it provides, but its controls are left out of the description and out of the auditor's tests. The description states which criteria its controls are expected to meet and the types of controls you expect it to operate. Those expectations are the complementary subservice organization controls, or CSOCs.",
      "Under the inclusive method, the description includes the subservice organization's relevant controls and the auditor tests them as part of the engagement. That needs the vendor's cooperation and a written assertion from its management, and it widens the examination, so it is much less common than carve-out.",
      "With either method you stay responsible for watching the vendor. Under carve-out, the usual practice is to obtain the vendor's own SOC 2 report each year, read its exceptions and its own complementary user entity controls, and confirm that the controls you rely on are covered. Record the result, because CC9.2 is about how you assess and manage vendor risk.",
      "Vestra links each subservice organization to a vendor and records the method used and the CSOCs expected. The Vendors page keeps assurance documents with their expiry dates, which is the evidence for the monitoring step.",
    ],
    links: [
      { label: "System description", to: "/soc2/system-description" },
      { label: "Vendors", to: "/vendors" },
    ],
  },
  {
    id: "guide-soc2-bridge-letters",
    title: "Bridge letters",
    topic: "Reports",
    summary: "A bridge letter is management's statement about what changed between the end of a report period and today. It is not part of the report, and the auditor does not give an opinion on it.",
    body: [
      "A SOC 2 report covers a period that has already ended, and by the time a customer reads it the period may have closed months earlier. A bridge letter, also called a gap letter, covers that gap. It is a short letter from the service organization's management to its customers, stating whether anything has changed since the period ended that would affect the controls described in the report.",
      "A typical letter names the report and the period it covers, gives the date of the letter, says whether management knows of significant changes to the system or its controls since then, and says whether any incidents or control failures occurred that would change the report's conclusions, listing them if they did. It also says plainly that it does not replace the report. It covers a short span, commonly up to about three months after the period ends, and after that customers expect the next report.",
      "A bridge letter is management's own representation. The auditor does not examine it or give an opinion on it, so it carries less weight than the report, and customers read it as a courtesy and not as assurance. Because it is a statement, accuracy matters: do not sign one until you have checked its claims against your records.",
      "Vestra does not generate bridge letters. The significant changes log on the system description page, the incident register, and the monitors on the Monitors page hold the facts you would check before signing. Have your auditor or counsel review the wording.",
    ],
    links: [
      { label: "System description", to: "/soc2/system-description" },
      { label: "Incidents", to: "/incidents" },
      { label: "Monitors", to: "/monitors" },
    ],
  },
  {
    id: "guide-soc2-lifecycle",
    title: "The SOC 2 lifecycle, and where each stage lives in Vestra",
    topic: "Lifecycle",
    summary: "Scoping, readiness, observation, fieldwork, and report: what happens in each stage and which Vestra page supports it.",
    body: [
      "A first SOC 2 report commonly needs several months of preparation before the observation period even starts. The work falls into five stages, and later cycles repeat observation, fieldwork, and report.",
      "Scoping. Decide which system the report covers, which categories are in scope, which report type you want, and which vendors are part of the system. Write down the commitments you make to customers, because they drive the categories. In Vestra this is the SOC 2 program page.",
      "Readiness. Compare what you do with the criteria, give each control an owner, write the policies, and close gaps before the clock starts. The Controls page tracks each criterion, the Policies page and the policy builder hold the policies, the Vendors page holds assurance documents, and the system description page is where you draft DC1 to DC9. Readiness here is derived from control state. It is not an opinion.",
      "Observation. In a Type 2 period the controls must operate and leave evidence. Run access reviews on the Access reviews page, log and close incidents on the Incidents page, record continuity exercises on the Continuity page, and watch the Monitors page and the registered checks for failures. Fix a failing control and keep the record of the fix. An exception you can explain is better than one you did not notice.",
      "Fieldwork. The auditor requests populations and samples, tests controls, interviews people, and reviews the description. Expect requests for lists such as every new hire, every change, and every incident in the period. The control matrix export on the SOC 2 program page gives you a consistent starting point for those conversations.",
      "Report. The auditor drafts the report, management responds to any exceptions and signs its assertion, and the report is issued. Share it with customers under a confidentiality agreement and plan the next period straight away so that no gap opens. Keep the facts for a bridge letter current for customers who ask.",
      "Vestra supports the work in each stage. It does not perform the audit, and it does not decide whether a criterion is met.",
    ],
    links: [
      { label: "SOC 2 program", to: "/soc2" },
      { label: "System description", to: "/soc2/system-description" },
      { label: "Controls", to: "/controls?framework=soc2" },
      { label: "Policies", to: "/policies" },
      { label: "Vendors", to: "/vendors" },
      { label: "Monitors", to: "/monitors" },
      { label: "Incidents", to: "/incidents" },
      { label: "Continuity", to: "/continuity" },
      { label: "Access reviews", to: "/access-reviews" },
    ],
  },
  {
    id: "guide-soc2-automation-limits",
    title: "What Vestra automates for SOC 2, and what it does not",
    topic: "Truth boundary",
    summary: "Registered checks and control monitors can show that something works, but only when a real run passes over real records. None of it is an audit opinion.",
    body: [
      "Vestra automates the collection and tracking of evidence. It does not audit you. An auditor is an independent licensed CPA firm, and only that firm can issue a SOC 2 report. Vestra's readiness figures describe the state of your own records, and they are not an opinion that a criterion is met.",
      "Registered checks call a vendor's API, for example your identity provider, source control, or edge network, and record the result as append-only evidence. A check proves nothing until a non-demo run has passed. A demo run is labeled as one and is never evidence, and a check module that the catalog declares but the runner has not registered is an intention and not a check. Even a passing check covers only the setting it reads: it supports a criterion and does not satisfy it.",
      "Control monitors evaluate rules over Vestra's own records, such as policies, personnel, tasks, vendors, risks, and incidents. A monitor counts as proof for its controls only when it is passing and its records are not sample records. A monitor over sample data, or over an empty population, proves nothing, in the same way that a demo run proves nothing.",
      "Manual controls stay manual. Reviews, approvals, training, tabletop exercises, and the judgment behind a risk decision happen between people. Vestra gives them a place to be recorded, assigned, and dated, and it reminds you when they are due. A record can show that an activity took place, but it cannot make the activity happen.",
      "Before you describe a control as connected, passing, or verified to a customer or an auditor, check the trigger of the latest run, whether the records behind a monitor are sample or real, and the date of the evidence. Sample records are labeled for that reason.",
    ],
    links: [
      { label: "Monitors", to: "/monitors" },
      { label: "Monitoring and check runs", to: "/monitoring" },
      { label: "SOC 2 controls", to: "/controls?framework=soc2" },
    ],
  },
  {
    id: "guide-soc2-policy-mapping",
    title: "How policy templates map to criteria, and why drafts are not linked",
    topic: "Policies",
    summary: "Each policy template shows the criteria it usually helps with. A generated draft is linked to nothing, so a draft cannot raise readiness.",
    body: [
      "Every template in the policy builder lists the SOC 2 criteria, and the PCI DSS requirements where the mapping is exact, that the policy commonly supports. Each code links to that control on the Controls page. The lists are deliberately short. They are suggestions and a starting point for the conversation with your auditor, not a statement that adopting the policy satisfies a criterion.",
      "The builder saves each generated policy as a draft and links it to no control. On the Controls page, a policy linked to a control counts as proof for that control, so linking a draft would let unapproved wording raise readiness. Publish the policy first, then link it on the Controls page to the controls it supports.",
      "A policy is only part of what an auditor needs. For most criteria the auditor also asks for evidence that the policy was followed: access reviews, change approvals, incident records, training completion. The templates set the cadence for those activities, and the records come from doing them.",
      "All template wording is original Vestra text. Treat it as a draft to adapt. Have counsel and the accountable owner review it against your business and your jurisdiction before approval, and do not adopt statements about practices you do not follow, because an auditor will test what the policy says.",
    ],
    links: [
      { label: "Policy builder", to: "/policy-builder" },
      { label: "Policies", to: "/policies" },
      { label: "SOC 2 controls", to: "/controls?framework=soc2" },
    ],
  },
];
