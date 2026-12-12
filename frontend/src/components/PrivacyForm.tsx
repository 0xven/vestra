import { useState, type FormEvent, type ReactNode } from "react";
import { Button } from "./ui";

export function PrivacyForm({
  children,
  action,
  submit,
}: {
  children: ReactNode;
  action: (data: FormData) => Promise<unknown>;
  submit: string;
}) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  async function send(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const subject = form.elements.namedItem("subject_id");
    if (subject instanceof HTMLInputElement) subject.value = "";
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await action(data);
      form.reset();
      setMessage("Saved.");
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Unable to save. Try again.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={send}>
      <fieldset disabled={busy}>
        {children}
        <Button type="submit" loading={busy}>
          {submit}
        </Button>
      </fieldset>
      {error && <p role="alert">{error}</p>}
      {message && <p role="status">{message}</p>}
    </form>
  );
}
