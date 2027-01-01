import { COLLECTIONS, repo } from "@/lib/db";
import type { CoupleRoom, VoiceMemory } from "@/types";

const voices = () => repo<VoiceMemory>(COLLECTIONS.voiceMemory);

export async function listVoiceMemories(room: CoupleRoom) {
  return voices().find({ roomId: room._id }, { sort: { createdAt: -1 }, limit: 100 });
}

export async function createVoiceMemory(input: {
  room: CoupleRoom;
  userId: string;
  title: string;
  url: string;
  publicId: string;
  duration: number;
  diaryEntryId?: string | null;
  memoryId?: string | null;
}) {
  return voices().insert({
    _id: crypto.randomUUID(),
    roomId: input.room._id,
    userId: input.userId,
    title: input.title.slice(0, 120),
    url: input.url,
    publicId: input.publicId,
    duration: Math.max(0, Math.round(input.duration)),
    diaryEntryId: input.diaryEntryId ?? null,
    memoryId: input.memoryId ?? null,
    transcript: null,
    createdAt: new Date(),
    updatedAt: new Date(),
  } as VoiceMemory);
}

export async function deleteVoiceMemory(id: string, room: CoupleRoom, userId: string) {
  const voice = await voices().findById(id);
  if (!voice || voice.roomId !== room._id) return false;
  // Room membership authorizes reading shared memories, not deleting the
  // partner's recording. Only the author may remove it.
  if (voice.userId !== userId) return false;
  return (await voices().deleteOne({ _id: id, userId })) > 0;
}

export async function voiceStats(room: CoupleRoom) {
  const rows = await voices().find({ roomId: room._id });
  return {
    count: rows.length,
    seconds: rows.reduce((total, row) => total + row.duration, 0),
  };
}
