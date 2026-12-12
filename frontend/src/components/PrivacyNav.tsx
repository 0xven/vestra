import { Files, Inbox } from "lucide-react";
import { NavLink } from "react-router";

export function PrivacyNav() {
  return (
    <nav aria-label="Privacy operations" className="privacy-nav">
      <NavLink to="/privacy/rights">
        <Inbox size={16} aria-hidden="true" />
        Rights requests
      </NavLink>
      <NavLink to="/privacy/notices">
        <Files size={16} aria-hidden="true" />
        Notices and consent
      </NavLink>
    </nav>
  );
}
