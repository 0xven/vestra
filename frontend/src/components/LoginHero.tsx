import { BadgeCheck, FileCheck2, Files, KeyRound, ScrollText, ShieldCheck, Truck } from "lucide-react";
import { PRODUCT_NAME } from "../lib/brand";

/** Product areas that orbit the hub in the composition. These are real
 * surfaces in the app (see AppShell navigation), not claims about results. */
const ORBIT_CHIPS = [
  { label: "Policies", icon: <FileCheck2 size={13}/>, className: "is-policies" },
  { label: "Controls", icon: <BadgeCheck size={13}/>, className: "is-controls" },
  { label: "Evidence", icon: <Files size={13}/>, className: "is-evidence" },
  { label: "Vendors", icon: <Truck size={13}/>, className: "is-vendors" },
  { label: "Trust Center", icon: <ShieldCheck size={13}/>, className: "is-trust" },
];

/** Facts about how the product works, each true of the code as shipped.
 * No counts: a signed-out page cannot derive them, so it states none. */
const PRINCIPLES = [
  { icon: <ScrollText size={15}/>, title: "One mapped catalog", copy: "PCI DSS v4.0.1 and SOC 2 requirements side by side." },
  { icon: <ShieldCheck size={15}/>, title: "Audited by design", copy: "Evidence is append-only and every change is logged." },
  { icon: <KeyRound size={15}/>, title: "Secrets stay server-side", copy: "Connector credentials are kept on the server." },
];

/** The original orbit composition: concentric tracks, a cobalt sweep, and a
 * lime pulse around the Vestra mark. Pure SVG, no vendor art or imagery. */
function OrbitArt() {
  const nodes = [
    { r: 150, angle: -32 }, { r: 150, angle: 118 }, { r: 150, angle: 212 },
    { r: 104, angle: 20 }, { r: 104, angle: 164 }, { r: 104, angle: 272 },
    { r: 196, angle: 68 }, { r: 196, angle: 250 },
  ];
  const point = (r: number, angle: number) => {
    const radians = (angle * Math.PI) / 180;
    return { x: 220 + r * Math.cos(radians), y: 220 + r * Math.sin(radians) };
  };
  return <svg className="login-orbit__svg" viewBox="0 0 440 440" aria-hidden="true" focusable="false">
    <defs>
      <radialGradient id="login-orbit-core" cx="50%" cy="50%" r="50%">
        <stop offset="0%" stopColor="#3b5bfd" stopOpacity=".55"/>
        <stop offset="60%" stopColor="#3b5bfd" stopOpacity=".08"/>
        <stop offset="100%" stopColor="#3b5bfd" stopOpacity="0"/>
      </radialGradient>
      <linearGradient id="login-orbit-sweep" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stopColor="#7f95ff" stopOpacity="0"/>
        <stop offset="100%" stopColor="#7f95ff" stopOpacity=".9"/>
      </linearGradient>
      <linearGradient id="login-orbit-lime" x1="0" y1="0" x2="1" y2="0">
        <stop offset="0%" stopColor="#c6f35e" stopOpacity="0"/>
        <stop offset="100%" stopColor="#c6f35e" stopOpacity=".85"/>
      </linearGradient>
    </defs>
    <circle cx="220" cy="220" r="210" fill="url(#login-orbit-core)"/>
    <circle className="login-orbit__track" cx="220" cy="220" r="196"/>
    <circle className="login-orbit__track login-orbit__track--dashed" cx="220" cy="220" r="150"/>
    <circle className="login-orbit__track" cx="220" cy="220" r="104"/>
    <circle className="login-orbit__track login-orbit__track--faint" cx="220" cy="220" r="62"/>
    {nodes.map(node => {
      const at = point(node.r, node.angle);
      return <line key={`${node.r}-${node.angle}`} className="login-orbit__spoke" x1="220" y1="220" x2={at.x} y2={at.y}/>;
    })}
    <g className="login-orbit__spin login-orbit__spin--slow">
      <path d="M 220 24 A 196 196 0 0 1 407 162" className="login-orbit__arc" stroke="url(#login-orbit-sweep)"/>
    </g>
    <g className="login-orbit__spin login-orbit__spin--reverse">
      <path d="M 116 220 A 104 104 0 0 1 220 116" className="login-orbit__arc login-orbit__arc--lime" stroke="url(#login-orbit-lime)"/>
    </g>
    {nodes.map((node, index) => {
      const at = point(node.r, node.angle);
      return <circle key={`n-${node.r}-${node.angle}`} className={`login-orbit__node${index === 3 ? " is-lime" : ""}`}
        cx={at.x} cy={at.y} r={index === 3 ? 4.5 : 3.2}/>;
    })}
    <circle className="login-orbit__pulse" cx={point(104, 20).x} cy={point(104, 20).y} r="5"/>
    <rect className="login-orbit__hub" x="186" y="186" width="68" height="68" rx="20"/>
    <rect className="login-orbit__hub-edge" x="186.5" y="186.5" width="67" height="67" rx="19.5"/>
    <circle cx="208" cy="208" r="6.5" fill="#fff" opacity=".95"/>
    <circle cx="232" cy="208" r="6.5" fill="#fff" opacity=".5"/>
    <circle cx="208" cy="232" r="6.5" fill="#fff" opacity=".5"/>
    <circle cx="232" cy="232" r="6.5" fill="#c6f35e"/>
  </svg>;
}

/** The obsidian brand panel shared by every unauthenticated page (sign in,
 * reset password). Theme-independent: it is the same dark surface in both. */
export function LoginHero() {
  return (
    <aside className="login-hero" aria-label={`About ${PRODUCT_NAME}`}>
      <div className="login-hero__grid" aria-hidden="true"/>
      <div className="login-hero__brand"><span className="brand-glyph"><i/><i/></span> {PRODUCT_NAME}</div>

      <div className="login-orbit" aria-hidden="true">
        <OrbitArt/>
        {ORBIT_CHIPS.map(chip => <span key={chip.label} className={`login-orbit__chip ${chip.className}`}>
          {chip.icon}{chip.label}
        </span>)}
        <div className="login-orbit__card">
          <span className="login-orbit__card-icon"><ShieldCheck size={14}/></span>
          <span className="login-orbit__card-copy">
            <strong>MFA coverage</strong>
            <small>One check, two frameworks</small>
          </span>
          <span className="login-orbit__card-tags"><span>PCI DSS 8.4.2</span><span>SOC 2 CC6.1</span></span>
        </div>
      </div>

      <div className="login-hero__copy">
        <p className="login-hero__headline">Compliance that runs itself, and proves it.</p>
        <p className="login-hero__lede">Policies, controls, evidence, and trust reporting in one continuously monitored workspace.</p>
        <ul className="login-hero__principles">
          {PRINCIPLES.map(item => <li key={item.title}>
            <span className="login-hero__principle-icon" aria-hidden="true">{item.icon}</span>
            <span><strong>{item.title}</strong><small>{item.copy}</small></span>
          </li>)}
        </ul>
      </div>
    </aside>
  );
}
