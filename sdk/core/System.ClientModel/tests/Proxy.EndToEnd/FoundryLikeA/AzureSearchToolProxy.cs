// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System.ClientModel.Primitives;
using System.Text.Json;
using OpenAILike.Responses;

namespace FoundryLikeA
{
    /// <summary>
    /// Proxy registered for <see cref="ResponseTool"/>, so it is considered for every <see cref="ResponseTool"/>
    /// subtype. It takes over reads only when the payload's "type" discriminator is "azure_search" and writes only
    /// <see cref="AzureSearchTool"/> instances; it declines everything else so the next proxy or the base library
    /// handles it.
    /// </summary>
    public sealed class AzureSearchToolProxy : PersistableModelProxy<ResponseTool>
    {
        private const string Discriminator = "azure_search";

        public override bool CanHandle(ResponseTool model, ModelReaderWriterOptions options) => model is AzureSearchTool;

        public override bool CanHandle(Utf8JsonReader reader, ModelReaderWriterOptions options)
        {
            using JsonDocument doc = JsonDocument.ParseValue(ref reader);
            return HasDiscriminator(doc.RootElement);
        }

        private static bool HasDiscriminator(JsonElement element)
            => element.TryGetProperty("type", out var t) && t.GetString() == Discriminator;

        public override ResponseTool Create(ref Utf8JsonReader reader, ModelReaderWriterOptions options)
        {
            using JsonDocument doc = JsonDocument.ParseValue(ref reader);
            return AzureSearchTool.Deserialize(doc.RootElement);
        }

        // Pass-through: invoke the original model's writer directly rather than re-entering ModelReaderWriter.
        public override void Write(Utf8JsonWriter writer, ModelReaderWriterOptions options)
            => ((IJsonModel<ResponseTool>)options.ProxiedModel!).Write(writer, options);
    }
}
