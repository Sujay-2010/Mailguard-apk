const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ALICE_UID = "alice_uid_001";
const BOB_UID = "bob_uid_002";

const [emulatorHost, emulatorPortStr] = (
  process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085"
).split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

function validAnalysisPayload(uid, overrides = {}) {
  const now = new Date(Date.now() - 1000);
  return {
    userId: uid,
    subjectPreview: "Urgent: Verify your corporate account",
    senderAddress: "security@paypa1-support.com",
    senderDomain: "paypa1-support.com",
    bodySha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    snippet: "Your account has been suspended. Click here within 24 hours.",
    classification: "PHISHING",
    riskLevel: "CRITICAL",
    spamProbability: 0.94,
    phishingIndicators: ["Urgent credential request", "Lookalike sender domain"],
    suspiciousPhrases: ["account has been suspended", "within 24 hours"],
    urlIndicators: ["http://paypa1-support.com/login"],
    explanation: "High-risk phishing indicators detected including lookalike domain and credential urgency.",
    recommendedActions: ["Do not click links", "Report sender to SOC"],
    sourceModule: "EMAIL_SCANNER",
    mlModelUsed: "Heuristic Preliminary Estimator",
    mlPredictionSimulated: true,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function validInvestigationPayload(uid, overrides = {}) {
  const now = new Date(Date.now() - 1000);
  return {
    userId: uid,
    caseCode: "INV-20261202-0001",
    title: "PayPal Lookalike Phishing Case",
    emailSubject: "Urgent: Verify your corporate account",
    senderAddress: "security@paypa1-support.com",
    contentSnippet: "Click here within 24 hours.",
    classification: "PHISHING",
    riskLevel: "CRITICAL",
    evidenceIndicators: ["Lookalike domain paypa1-support.com"],
    riskAssessment: "Critical credential harvesting attempt",
    notes: "Escalating to incident response.",
    status: "OPEN",
    timelineEvents: ["Case created from Email Scanner"],
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

test("Unauthenticated requests are denied across all collections", async () => {
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).get());
  await assertFails(unauthDb.collection("user_preferences").doc(ALICE_UID).get());
  await assertFails(unauthDb.collection("analyses").where("userId", "==", ALICE_UID).get());
  await assertFails(unauthDb.collection("investigations").where("userId", "==", ALICE_UID).get());
  await assertFails(unauthDb.collection("notifications").where("userId", "==", ALICE_UID).get());
  await assertFails(unauthDb.collection("model_metadata").where("userId", "==", ALICE_UID).get());
  await assertFails(
    unauthDb.collection("analyses").doc("a1").set(validAnalysisPayload(ALICE_UID))
  );
});

test("User profile & preferences enforce strict ownership and reject privilege escalation", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const now = new Date(Date.now() - 1000);

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).set({
      userId: ALICE_UID,
      displayName: "Alice Analyst",
      email: "alice@example.com",
      role: "ANALYST",
      createdAt: now,
      updatedAt: now,
    })
  );

  // Reject self-assigned ADMIN role
  await assertFails(
    bobDb.collection("users").doc(BOB_UID).set({
      userId: BOB_UID,
      displayName: "Bob",
      role: "ADMIN",
      createdAt: now,
      updatedAt: now,
    })
  );

  // Cross-user read/write blocked
  await assertFails(bobDb.collection("users").doc(ALICE_UID).get());

  // Preferences CRUD
  await assertSucceeds(
    aliceDb.collection("user_preferences").doc(ALICE_UID).set({
      userId: ALICE_UID,
      themeMode: "LIGHT",
      language: "en",
      notifyHighRisk: true,
      notifyWeeklyDigest: false,
      storeFullEmailBody: false,
      retentionDays: 30,
      createdAt: now,
      updatedAt: now,
    })
  );
  await assertFails(bobDb.collection("user_preferences").doc(ALICE_UID).get());
});

test("Analyses enforce ownership, filtered queries, @DocumentId exclusion, and timestamp bounds", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();

  await assertSucceeds(
    aliceDb.collection("analyses").doc("analysis_1").set(validAnalysisPayload(ALICE_UID))
  );

  // Filtered query succeeds, unfiltered query fails
  await assertSucceeds(
    aliceDb.collection("analyses").where("userId", "==", ALICE_UID).get()
  );
  await assertFails(aliceDb.collection("analyses").get());

  // Cross-user access denied
  await assertFails(bobDb.collection("analyses").doc("analysis_1").get());
  await assertFails(bobDb.collection("analyses").doc("analysis_1").delete());

  // Reject Ghost / @DocumentId `id` field
  await assertFails(
    aliceDb.collection("analyses").doc("analysis_2").set(
      validAnalysisPayload(ALICE_UID, { id: "analysis_2" })
    )
  );

  // Reject future timestamp
  await assertFails(
    aliceDb.collection("analyses").doc("analysis_3").set(
      validAnalysisPayload(ALICE_UID, { createdAt: new Date(Date.now() + 60000) })
    )
  );

  // Reject forged userId
  await assertFails(
    aliceDb.collection("analyses").doc("analysis_4").set(validAnalysisPayload(BOB_UID))
  );
});

test("Investigations enforce relational analysisId check and terminal CLOSED lock", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();

  await assertSucceeds(
    aliceDb.collection("analyses").doc("analysis_1").set(validAnalysisPayload(ALICE_UID))
  );

  // Valid investigation linked to Alice's analysis
  await assertSucceeds(
    aliceDb.collection("investigations").doc("inv_1").set(
      validInvestigationPayload(ALICE_UID, { analysisId: "analysis_1" })
    )
  );

  // Reject linking to nonexistent or Bob's analysis
  await assertFails(
    bobDb.collection("investigations").doc("inv_bob").set(
      validInvestigationPayload(BOB_UID, { analysisId: "analysis_1" })
    )
  );

  // Update notes & move to CLOSED
  await assertSucceeds(
    aliceDb.collection("investigations").doc("inv_1").update({
      notes: "Confirmed phishing domain blocked.",
      status: "CLOSED",
      updatedAt: new Date(Date.now() - 500),
    })
  );

  // Terminal CLOSED state blocks subsequent updates
  await assertFails(
    aliceDb.collection("investigations").doc("inv_1").update({
      status: "OPEN",
      updatedAt: new Date(Date.now() - 100),
    })
  );
});

test("Notifications and ModelMetadata enforce owner isolation and schema checks", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const now = new Date(Date.now() - 1000);

  await assertSucceeds(
    aliceDb.collection("notifications").doc("notif_1").set({
      userId: ALICE_UID,
      title: "Critical Phishing Detected",
      message: "Message from paypa1-support.com flagged.",
      severity: "CRITICAL",
      category: "THREAT_ALERT",
      readFlag: false,
      relatedAnalysisId: "analysis_1",
      createdAt: now,
      updatedAt: now,
    })
  );

  await assertSucceeds(
    aliceDb.collection("notifications").doc("notif_1").update({
      readFlag: true,
      updatedAt: new Date(Date.now() - 500),
    })
  );

  await assertFails(bobDb.collection("notifications").doc("notif_1").get());

  await assertSucceeds(
    aliceDb.collection("model_metadata").doc("model_lr").set({
      userId: ALICE_UID,
      modelKey: "logistic_regression",
      displayName: "Logistic Regression",
      algorithm: "LOGISTIC_REGRESSION",
      version: "1.0.0",
      endpointUrl: "https://ml.example.com",
      metricsAvailable: false,
      lastTrainingDate: "Not connected",
      datasetName: "External Python ML Service",
      datasetSize: 0,
      accuracy: 0.0,
      precision: 0.0,
      recall: 0.0,
      f1Score: 0.0,
      confusionMatrix: [0, 0, 0, 0],
      createdAt: now,
      updatedAt: now,
    })
  );

  await assertSucceeds(
    aliceDb.collection("model_metadata").where("userId", "==", ALICE_UID).get()
  );
  await assertFails(bobDb.collection("model_metadata").doc("model_lr").get());
});
