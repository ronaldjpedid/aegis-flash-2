export function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

export function assertEquals<T>(
  actual: T,
  expected: T,
  message = "Values differ",
): void {
  if (actual !== expected) {
    throw new Error(
      `${message}: expected ${String(expected)}, received ${String(actual)}`,
    );
  }
}

export function assertBytesEqual(
  actual: Uint8Array,
  expected: Uint8Array,
  message = "Byte arrays differ",
): void {
  if (actual.length !== expected.length) {
    throw new Error(
      `${message}: expected ${expected.length} bytes, received ${actual.length}`,
    );
  }
  for (let index = 0; index < actual.length; index++) {
    if (actual[index] !== expected[index]) {
      throw new Error(`${message}: first difference at byte ${index}`);
    }
  }
}

export async function assertRejects(
  operation: () => Promise<unknown>,
  messageIncludes?: string,
): Promise<Error> {
  try {
    await operation();
  } catch (error) {
    const normalized = error instanceof Error
      ? error
      : new Error(String(error));
    if (messageIncludes && !normalized.message.includes(messageIncludes)) {
      throw new Error(
        `Expected error containing ${
          JSON.stringify(messageIncludes)
        }, got ${normalized.message}`,
      );
    }
    return normalized;
  }
  throw new Error("Expected operation to reject");
}

export function readableFromChunks(
  chunks: Uint8Array[],
): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(chunk);
      controller.close();
    },
  });
}

export function collectWritable(
  chunks: Uint8Array[],
): WritableStream<Uint8Array> {
  return new WritableStream<Uint8Array>({
    write(chunk) {
      chunks.push(chunk.slice());
    },
  });
}

export function concat(chunks: Uint8Array[]): Uint8Array {
  const size = chunks.reduce((total, chunk) => total + chunk.length, 0);
  const output = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.length;
  }
  return output;
}
