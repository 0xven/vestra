import { useId, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { motion } from "motion/react";
import { useSearchParams } from "react-router";
import { Check, CircleCheck, LinkIcon, LockKeyhole } from "lucide-react";
import { AppApiError } from "../lib/appApi";
import { resetPassword } from "../lib/authApi";
import { Button } from "../components/ui";
import { LoginHero } from "../components/LoginHero";
import { LoginError, LoginField, PasswordToggle } from "./LoginPage";

export default function ResetPasswordPage() {
  const [searchParams] = useSearchParams();
  const token = searchParams.get("token") ?? "";
  const errorId = useId();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");

  const submit = useMutation({
    mutationFn: () => resetPassword(token, password),
    onError: (caught: unknown) => {
      setError(caught instanceof AppApiError ? caught.message : "Could not reset your password. Try again.");
    },
  });

  const longEnough = password.length >= 8;
  const matches = confirm.length > 0 && password === confirm;

  return (
    <main className="login-page">
      <LoginHero/>
      <div className="login-panel">
        <motion.div className={`login-card${!token || submit.isSuccess ? " login-card--confirmation" : ""}`}
          initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: .24, ease: [0.16, 1, 0.3, 1] }}>
          {!token ? (
            <>
              <span className="login-confirmation-icon login-confirmation-icon--warn"><LinkIcon size={22}/></span>
              <header className="login-card__head">
                <h1>This link is missing its token</h1>
                <p className="quiet-line">Request a new reset link from the sign-in page.</p>
              </header>
              <Button variant="primary" size="lg" className="login-submit" onClick={() => { window.location.href = "/"; }}>Back to sign in</Button>
            </>
          ) : submit.isSuccess ? (
            <>
              <span className="login-confirmation-icon"><CircleCheck size={22}/></span>
              <header className="login-card__head">
                <h1>Password updated</h1>
                <p className="quiet-line">Sign in with your new password.</p>
              </header>
              <Button variant="primary" size="lg" className="login-submit" onClick={() => { window.location.href = "/"; }}>Back to sign in</Button>
            </>
          ) : (
            <>
              <header className="login-card__head">
                <h1>Choose a new password</h1>
                <p className="quiet-line">This link works once and expires 30 minutes after it was sent.</p>
              </header>
              <form
                className="login-form"
                aria-busy={submit.isPending}
                onSubmit={event => {
                  event.preventDefault();
                  if (password.length < 8) { setError("Password must be at least 8 characters."); return; }
                  if (password !== confirm) { setError("Those passwords do not match."); return; }
                  setError("");
                  submit.mutate();
                }}
              >
                <LoginField
                  label="New password"
                  icon={<LockKeyhole size={16}/>}
                  trailing={<PasswordToggle shown={showPassword} disabled={submit.isPending} onToggle={() => setShowPassword(value => !value)}/>}
                  type={showPassword ? "text" : "password"}
                  autoComplete="new-password"
                  required
                  minLength={8}
                  placeholder="At least 8 characters"
                  disabled={submit.isPending}
                  value={password}
                  error={error ? errorId : undefined}
                  onChange={event => setPassword(event.target.value)}
                />
                <LoginField
                  label="Confirm new password"
                  icon={<LockKeyhole size={16}/>}
                  type={showPassword ? "text" : "password"}
                  autoComplete="new-password"
                  required
                  disabled={submit.isPending}
                  value={confirm}
                  error={error ? errorId : undefined}
                  onChange={event => setConfirm(event.target.value)}
                />
                <ul className="login-requirements" aria-label="Password requirements">
                  <li className={longEnough ? "is-met" : ""}><span aria-hidden="true"><Check size={11}/></span><span className="visually-hidden">{longEnough ? "Met: " : "Not met: "}</span>At least 8 characters</li>
                  <li className={matches ? "is-met" : ""}><span aria-hidden="true"><Check size={11}/></span><span className="visually-hidden">{matches ? "Met: " : "Not met: "}</span>Both entries match</li>
                </ul>
                {error && <LoginError id={errorId}>{error}</LoginError>}
                <Button type="submit" variant="primary" size="lg" className="login-submit" loading={submit.isPending}>
                  {submit.isPending ? "Resetting…" : "Reset password"}
                </Button>
              </form>
            </>
          )}
        </motion.div>
      </div>
    </main>
  );
}
