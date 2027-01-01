import { describe, expect, it } from "vitest";

import { COLLECTIONS, repo } from "@/lib/db";
import { makeCouple, makeUser } from "@/tests/factories";
import {
  registerPushSubscription,
  removePushSubscription,
} from "@/services/notifications.service";
import { createVoiceMemory, deleteVoiceMemory } from "@/services/voice.service";
import type { PushSubscription, VoiceMemory } from "@/types";

describe("owner-scoped account resources", () => {
  it("does not let another user claim or delete a push subscription", async () => {
    const owner = await makeUser({ name: "Push owner" });
    const other = await makeUser({ name: "Other user" });
    const subscription = {
      endpoint: `https://push.example/${crypto.randomUUID()}`,
      keys: { p256dh: "owner-key", auth: "owner-auth" },
    };

    expect(await registerPushSubscription(owner.id, subscription, null)).toBe(true);
    expect(await registerPushSubscription(other.id, subscription, null)).toBe(false);

    const stored = await repo<PushSubscription>(COLLECTIONS.pushSubscription).findOne({
      endpoint: subscription.endpoint,
    });
    expect(stored?.userId).toBe(owner.id);
    expect(stored?.keys.p256dh).toBe("owner-key");

    expect(await removePushSubscription(other.id, subscription.endpoint)).toBe(0);
    expect(
      await repo<PushSubscription>(COLLECTIONS.pushSubscription).findOne({ endpoint: subscription.endpoint }),
    ).not.toBeNull();

    expect(await removePushSubscription(owner.id, subscription.endpoint)).toBe(1);
    expect(
      await repo<PushSubscription>(COLLECTIONS.pushSubscription).findOne({ endpoint: subscription.endpoint }),
    ).toBeNull();
  });

  it("allows only the author to delete a room voice recording", async () => {
    const { a, b, room } = await makeCouple();
    const voice = await createVoiceMemory({
      room,
      userId: a.id,
      title: "Private recording",
      url: "https://media.example/recording",
      publicId: "recording-id",
      duration: 12,
    });

    expect(await deleteVoiceMemory(voice._id, room, b.id)).toBe(false);
    expect(await repo<VoiceMemory>(COLLECTIONS.voiceMemory).findById(voice._id)).not.toBeNull();

    expect(await deleteVoiceMemory(voice._id, room, a.id)).toBe(true);
    expect(await repo<VoiceMemory>(COLLECTIONS.voiceMemory).findById(voice._id)).toBeNull();
  });
});
