// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.ClientModel.Primitives;
using System.Text.Json;
using System.Threading;
using OpenAILike.Responses;

namespace Proxy.EndToEnd.Tests
{
    /// <summary>
    /// Test-only decorator that forwards the <c>CanHandle</c> checks and the JSON reads and writes to a library proxy and
    /// counts the reads and writes the library proxy performed. The base class reads and writes
    /// <see cref="BinaryData"/> through the JSON members, so every read and write is counted once. Selection stays with
    /// the wrapped proxy's <c>CanHandle</c> methods, so the counts show which models and payloads that proxy actually
    /// took over.
    /// </summary>
    internal sealed class RecordingResponseToolProxy : PersistableModelProxy<ResponseTool>
    {
        private readonly PersistableModelProxy<ResponseTool> _inner;
        private int _reads;
        private int _writes;

        public RecordingResponseToolProxy(PersistableModelProxy<ResponseTool> inner)
        {
            _inner = inner;
        }

        public int Reads => Volatile.Read(ref _reads);

        public int Writes => Volatile.Read(ref _writes);

        public override bool CanHandle(ResponseTool model, ModelReaderWriterOptions options)
            => _inner.CanHandle(model, options);

        public override bool CanHandle(ReadOnlyMemory<byte> data, ModelReaderWriterOptions options)
            => _inner.CanHandle(data, options);

        public override bool CanHandle(Utf8JsonReader reader, ModelReaderWriterOptions options)
            => _inner.CanHandle(reader, options);

        public override void Write(Utf8JsonWriter writer, ModelReaderWriterOptions options)
        {
            Interlocked.Increment(ref _writes);
            _inner.Write(writer, options);
        }

        public override ResponseTool Create(ref Utf8JsonReader reader, ModelReaderWriterOptions options)
        {
            Interlocked.Increment(ref _reads);
            return _inner.Create(ref reader, options);
        }
    }
}
