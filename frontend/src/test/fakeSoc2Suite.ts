/**
 * The SOC 2 surfaces' fakes, composed once so the design preview wires them
 * with one line and each feature keeps its fake in its own file.
 */

import { FakeAccessReviewsApi } from "./fakeAccessReviews";
import { FakeContinuityApi } from "./fakeContinuity";
import { FakeIncidentsApi } from "./fakeIncidents";
import { FakeMonitorsApi } from "./fakeMonitors";
import { FakeRegulatoryApi } from "./fakeRegulatory";
import { FakeSoc2ProgramApi } from "./fakeSoc2Program";
import { FakeSystemDescriptionApi } from "./fakeSystemDescription";

type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export function soc2Handlers(): FetchLike[] {
  return [
    new FakeSoc2ProgramApi().handler,
    new FakeSystemDescriptionApi().handler,
    new FakeMonitorsApi().handler,
    new FakeIncidentsApi().handler,
    new FakeRegulatoryApi().handler,
    new FakeContinuityApi().handler,
    new FakeAccessReviewsApi().handler,
  ];
}
