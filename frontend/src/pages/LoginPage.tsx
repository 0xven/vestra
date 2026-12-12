import { useId, useState } from "react";
import type { InputHTMLAttributes, ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { motion } from "motion/react";
import { ArrowLeft, ArrowRight, CircleAlert, Eye, EyeOff, KeyRound, LockKeyhole, Mail, MailCheck } from "lucide-react";
import { AppApiError, appQueryKeys } from "../lib/appApi";
import { fetchSsoProviders, forgotPassword, login, startSsoLogin } from "../lib/authApi";
import { PRODUCT_NAME } from "../lib/brand";
import { Button } from "../components/ui";
import { LoginHero } from "../components/LoginHero";

const cardMotion = {
  initial: { opacity: 0, y: 8 },
  animate: { opacity: 1, y: 0 },
  transition: { duration: .24, ease: [0.16, 1, 0.3, 1] as const },
};

/** A labelled input with a leading icon and an optional trailing control. */
export function LoginField({ label, icon, trailing, labelAside, error, ...input }: InputHTMLAttributes<HTMLInputElement> & {
  label: string; icon: ReactNode; trailing?: ReactNode; labelAside?: ReactNode; error?: string | undefined;
}) {
  const id = useId();
  return <div className="login-field">
    <span className="login-field__label-row"><label htmlFor={id}>{label}</label>{labelAside}</span>
    <span className={`login-field__control${trailing ? " has-trailing" : ""}`}>
      <span className="login-field__icon" aria-hidden="true">{icon}</span>
      <input id={id} aria-invalid={error ? true : undefined} aria-describedby={error} {...input}/>
      {trailing}
    </span>
  </div>;
}

export function LoginError({ id, children }: { id: string; children: ReactNode }) {
  return <p className="login-error" role="alert" id={id}><CircleAlert size={16} aria-hidden="true"/><span>{children}</span></p>;
}

export function PasswordToggle({ shown, onToggle, disabled }: { shown: boolean; onToggle: () => void; disabled?: boolean }) {
  return <button type="button" className="login-field__toggle" aria-label={shown ? "Hide password" : "Show password"}
    aria-pressed={shown} disabled={disabled} onClick={onToggle}>
    {shown ? <EyeOff size={16}/> : <Eye size={16}/>}
  </button>;
}

export default function LoginPage() {
  const queryClient = useQueryClient();
  const errorId = useId();
  const forgotErrorId = useId();
  const [mode, setMode] = useState<"signin" | "forgot" | "sent">("signin");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  // The server redirects to /?sso_error=1 when a single sign-on callback fails or is refused.
  const [error, setError] = useState(() => {
    try {
      return new URLSearchParams(window.location.search).get("sso_error")
        ? "Single sign-on did not complete. Start it again from this page." : "";
    } catch { return ""; }
  });
  const [forgotError, setForgotError] = useState("");
  // Stays true through the session refetch that follows a successful sign-in,
  // not just the login request itself, so the page keeps showing feedback for
  // the whole gap instead of reverting to idle right before the app swaps in.
  const [settling, setSettling] = useState(false);

  const providers = useQuery({ queryKey: ["auth", "sso-providers"], queryFn: fetchSsoProviders });

  const signIn = useMutation({
    mutationFn: () => login(email, password),
    onSuccess: () => {
      setError("");
      setSettling(true);
      void queryClient.invalidateQueries({ queryKey: appQueryKeys.session });
    },
    onError: (caught: unknown) => {
      setSettling(false);
      setError(caught instanceof AppApiError ? caught.message : "Sign-in failed. Try again.");
    },
  });
  const pending = signIn.isPending || settling;

  const sendResetLink = useMutation({
    mutationFn: () => forgotPassword(email),
    onSuccess: () => { setForgotError(""); setMode("sent"); },
    onError: (caught: unknown) => {
      setForgotError(caught instanceof AppApiError ? caught.message : "Could not send a reset link. Try again.");
    },
  });

  const ssoProviders = providers.data?.providers ?? [];

  return (
    <main className="login-page">
      <LoginHero/>

      <div className="login-panel">

        {mode === "signin" && (
          <motion.div key="signin" className="login-card" {...cardMotion}>
            <header className="login-card__head">
              <h1>Sign in to {PRODUCT_NAME}</h1>
              <p className="quiet-line">Continuous compliance, evidence, and trust in one workspace.</p>
            </header>

            <form
              onSubmit={event => {
                event.preventDefault();
                signIn.mutate();
              }}
              className="login-form"
              aria-busy={pending}
            >
              <LoginField
                label="Email"
                icon={<Mail size={16}/>}
                type="email"
                autoComplete="email"
                required
                placeholder="name@company.com"
                disabled={pending}
                value={email}
                error={error ? errorId : undefined}
                onChange={event => setEmail(event.target.value)}
              />
              <LoginField
                label="Password"
                icon={<LockKeyhole size={16}/>}
                labelAside={<button type="button" className="login-forgot-link" onClick={() => { setForgotError(""); setMode("forgot"); }}>Forgot password?</button>}
                trailing={<PasswordToggle shown={showPassword} disabled={pending} onToggle={() => setShowPassword(value => !value)}/>}
                type={showPassword ? "text" : "password"}
                autoComplete="current-password"
                required
                disabled={pending}
                value={password}
                error={error ? errorId : undefined}
                onChange={event => setPassword(event.target.value)}
              />
              {error && <LoginError id={errorId}>{error}</LoginError>}
              <Button type="submit" variant="primary" size="lg" className="login-submit" loading={pending}>
                {pending ? "Signing in…" : <>Sign in <ArrowRight size={16} className="login-submit__arrow"/></>}
              </Button>
            </form>

            {ssoProviders.length > 0 && (
              <div className="login-sso">
                <p className="login-divider"><span>Or continue with</span></p>
                {ssoProviders.map(provider => (
                  <Button key={provider.id} size="lg" className="login-sso__button" disabled={pending} onClick={() => {
                    setError("");
                    startSsoLogin(provider.id).catch(() => setError("Single sign-on could not start. Try again."));
                  }}>
                    <KeyRound size={16}/> Sign in with {provider.label}
                  </Button>
                ))}
              </div>
            )}

            <p className="login-card__foot">New to this workspace? An administrator creates your account.</p>
          </motion.div>
        )}

        {mode === "forgot" && (
          <motion.div key="forgot" className="login-card" {...cardMotion}>
            <button type="button" className="back-link" onClick={() => setMode("signin")}><ArrowLeft size={15}/> Back to sign in</button>
            <header className="login-card__head">
              <h1>Reset your password</h1>
              <p className="quiet-line">Enter your email and, if it has a {PRODUCT_NAME} account, we will send a one-time reset link.</p>
            </header>

            <form
              onSubmit={event => { event.preventDefault(); sendResetLink.mutate(); }}
              className="login-form"
              aria-busy={sendResetLink.isPending}
            >
              <LoginField
                label="Email"
                icon={<Mail size={16}/>}
                type="email"
                autoComplete="email"
                required
                placeholder="name@company.com"
                disabled={sendResetLink.isPending}
                value={email}
                error={forgotError ? forgotErrorId : undefined}
                onChange={event => setEmail(event.target.value)}
              />
              {forgotError && <LoginError id={forgotErrorId}>{forgotError}</LoginError>}
              <Button type="submit" variant="primary" size="lg" className="login-submit" loading={sendResetLink.isPending}>
                {sendResetLink.isPending ? "Sending…" : "Send reset link"}
              </Button>
            </form>
          </motion.div>
        )}

        {mode === "sent" && (
          <motion.div key="sent" className="login-card login-card--confirmation" {...cardMotion}>
            <span className="login-confirmation-icon"><MailCheck size={22}/></span>
            <header className="login-card__head">
              <h1>Check your email</h1>
              <p className="quiet-line">If {email} has a {PRODUCT_NAME} account, a reset link is on its way. It expires in 30 minutes and works once.</p>
            </header>
            <button type="button" className="back-link" onClick={() => setMode("signin")}><ArrowLeft size={15}/> Back to sign in</button>
          </motion.div>
        )}
      </div>
    </main>
  );
}
