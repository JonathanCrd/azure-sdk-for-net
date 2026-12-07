// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System.ClientModel.Primitives;

namespace OpenAILike.Responses
{
    /// <summary>
    /// Options for <see cref="ResponsesClient"/>. Proxies are added with
    /// <see cref="ClientPipelineOptions.AddProxy{T}(PersistableModelProxy{T})"/>.
    /// </summary>
    public class ResponsesClientOptions : ClientPipelineOptions
    {
    }
}
