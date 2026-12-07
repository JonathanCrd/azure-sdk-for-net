// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.ClientModel;
using System.ClientModel.Primitives;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FoundryLikeA;
using FoundryLikeB;
using NUnit.Framework;
using OpenAILike;
using OpenAILike.Mocks;
using OpenAILike.Responses;
using static Proxy.EndToEnd.Tests.ProxyTestPayloads;

namespace Proxy.EndToEnd.Tests
{
    /// <summary>
    /// The proxies a mock client takes from its options at construction through
    /// <see cref="ClientPipelineOptions.TryCreateModelReaderWriterOptions(string, out ModelReaderWriterOptions?)"/>, the
    /// null checks of the libraries' provisional registration helpers, and concurrency isolation between requests and
    /// between clients. The behavior of <see cref="ClientPipelineOptions.AddProxy{T}(PersistableModelProxy{T})"/> on the
    /// options themselves is covered by System.ClientModel.Tests.
    /// </summary>
    public class ClientOptionsProxyTests
    {
        private static readonly ApiKeyCredential s_credential = new("local-test-key");

        [Test]
        public void RegistrationHelpers_RejectNullOptions()
        {
            Assert.Throws<ArgumentNullException>(() => FoundryLikeAExtensions.AddAzureSerializationExtensions((OpenAIClientOptions)null!));
            Assert.Throws<ArgumentNullException>(() => FoundryLikeAExtensions.AddAzureSerializationExtensions((ResponsesClientOptions)null!));
            Assert.Throws<ArgumentNullException>(() => FoundryLikeAExtensions.AddAzureSerializationExtensions((ModelReaderWriterOptions)null!));
            Assert.Throws<ArgumentNullException>(() => FoundryLikeBExtensions.AddBingSerializationExtensions((OpenAIClientOptions)null!));
            Assert.Throws<ArgumentNullException>(() => FoundryLikeBExtensions.AddBingSerializationExtensions((ResponsesClientOptions)null!));
            Assert.Throws<ArgumentNullException>(() => FoundryLikeBExtensions.AddBingSerializationExtensions((ModelReaderWriterOptions)null!));
        }

        [Test]
        public async Task ClientConstruction_FreezesProxyRegistrations()
        {
            var options = new ResponsesClientOptions
            {
                Transport = CannedResponseTransport.Sequence(
                    ResponseJson("azure_search", "index_name", "docs"),
                    ResponseJson("bing_grounding", "market", "en-US"))
            };
            options.AddAzureSerializationExtensions();
            var client = new ResponsesClient(s_credential, options);

            // Constructing the client creates its pipeline, which freezes the options, so proxies can't be added anymore.
            Assert.Throws<InvalidOperationException>(
                () => options.AddProxy(new BingGroundingToolProxy()));
            Assert.Throws<InvalidOperationException>(
                () => options.AddBingSerializationExtensions());

            // Only the proxy added before construction applies, so the Bing tool falls back to the base library.
            ResponseTool azure = (await client.GetResponseAsync("azure")).Value.Tools.Single();
            ResponseTool bing = (await client.GetResponseAsync("bing")).Value.Tools.Single();
            Assert.That(azure, Is.InstanceOf<AzureSearchTool>());
            Assert.That(bing, Is.InstanceOf<UnknownResponseTool>());
        }

        [Test]
        public async Task AddingProxiesAfterClientConstructionThrows()
        {
            string response = "{\"id\":\"response-id\",\"model\":\"test-model\",\"tools\":["
                + $"{AzureToolJson},{BingToolJson}]}}";
            var responsesOptions = new ResponsesClientOptions { Transport = new CannedResponseTransport(response) };
            responsesOptions.AddAzureSerializationExtensions();
            var openAIOptions = new OpenAIClientOptions { Transport = new CannedResponseTransport(response) };
            openAIOptions.AddAzureSerializationExtensions();
            var wrapperOptions = new ResponsesClientOptions { Transport = new CannedResponseTransport(response) };
            wrapperOptions.AddBingSerializationExtensions();

            var responsesClient = new ResponsesClient(s_credential, responsesOptions);
            var openAIClient = new OpenAIClient(s_credential, openAIOptions);
            var wrapperClient = new AzureResponsesClient(s_credential, wrapperOptions);

            foreach (ClientPipelineOptions options in new ClientPipelineOptions[] { responsesOptions, openAIOptions, wrapperOptions })
            {
                Assert.Throws<InvalidOperationException>(() => options.AddProxy(new BingGroundingToolProxy()));
                Assert.Throws<InvalidOperationException>(() => options.AddProxy(new AzureSearchToolProxy()));
            }

            Assert.Throws<InvalidOperationException>(() => responsesOptions.AddBingSerializationExtensions());
            Assert.Throws<InvalidOperationException>(() => openAIOptions.AddBingSerializationExtensions());
            Assert.Throws<InvalidOperationException>(() => wrapperOptions.AddAzureSerializationExtensions());

            // Each client applies only the proxies added before it was constructed, including the wrapper's own.
            IList<ResponseTool> responsesTools = (await responsesClient.GetResponseAsync("responses")).Value.Tools;
            IList<ResponseTool> openAITools = (await openAIClient.GetResponsesClient().GetResponseAsync("openai")).Value.Tools;
            IList<ResponseTool> wrapperTools = (await wrapperClient.GetResponseAsync("wrapper")).Value.Tools;
            Assert.That(responsesTools[0], Is.InstanceOf<AzureSearchTool>());
            Assert.That(responsesTools[1], Is.InstanceOf<UnknownResponseTool>());
            Assert.That(openAITools[0], Is.InstanceOf<AzureSearchTool>());
            Assert.That(openAITools[1], Is.InstanceOf<UnknownResponseTool>());
            Assert.That(wrapperTools[0], Is.InstanceOf<AzureSearchTool>());
            Assert.That(wrapperTools[1], Is.InstanceOf<BingGroundingTool>());
        }

        [Test]
        public async Task ClientConcurrentRequestsKeepSerializedToolsIndependent()
        {
            var transport = new CannedResponseTransport(ResponseJson("azure_search", "index_name", "response"));
            var options = new ResponsesClientOptions { Transport = transport };
            options.AddAzureSerializationExtensions();
            var client = new ResponsesClient(s_credential, options);
            var calls = new List<Task<ClientResult<ResponseResult>>>();

            for (int i = 0; i < 8; i++)
            {
                var request = new CreateResponseOptions("test-model", [ResponseItem.CreateUserMessageItem("hello")]);
                request.Tools.Add(new AzureSearchTool($"index-{i}"));
                calls.Add(Task.Run(() => client.CreateResponseAsync(request)));
            }

            ClientResult<ResponseResult>[] results = await Task.WhenAll(calls);

            var requestNames = new HashSet<string>();
            while (transport.RequestBodies.TryDequeue(out BinaryData? requestBody))
            {
                using JsonDocument document = JsonDocument.Parse(requestBody);
                requestNames.Add(document.RootElement.GetProperty("tools")[0].GetProperty("index_name").GetString()!);
            }

            Assert.That(requestNames, Has.Count.EqualTo(8));
            for (int i = 0; i < 8; i++)
            {
                Assert.That(requestNames, Does.Contain($"index-{i}"));
            }
            Assert.That(results.Select(r => r.Value.Tools.Single()), Is.All.InstanceOf<AzureSearchTool>());
        }

        [Test]
        public async Task SeparateClients_ConcurrentCallsDoNotShareProxyRegistrations()
        {
            using var barrier = new Barrier(2);
            var azureOptions = new ResponsesClientOptions
            {
                Transport = new CannedResponseTransport(ResponseJson("azure_search", "index_name", "docs"), processBarrier: barrier)
            };
            azureOptions.AddAzureSerializationExtensions();
            var bingOnlyOptions = new ResponsesClientOptions
            {
                Transport = new CannedResponseTransport(ResponseJson("azure_search", "index_name", "docs"), processBarrier: barrier)
            };
            bingOnlyOptions.AddBingSerializationExtensions();
            var azureClient = new ResponsesClient(s_credential, azureOptions);
            var bingOnlyClient = new ResponsesClient(s_credential, bingOnlyOptions);

            // Each call blocks inside the transport until both are in flight, so the reads genuinely overlap.
            Task<ClientResult<ResponseResult>> azureCall = Task.Factory.StartNew(
                () => azureClient.GetResponseAsync("azure"),
                CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap();
            Task<ClientResult<ResponseResult>> bingOnlyCall = Task.Factory.StartNew(
                () => bingOnlyClient.GetResponseAsync("bing"),
                CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap();
            await Task.WhenAll(azureCall, bingOnlyCall);

            Assert.That(azureCall.Result.Value.Tools.Single(), Is.InstanceOf<AzureSearchTool>());
            Assert.That(bingOnlyCall.Result.Value.Tools.Single(), Is.InstanceOf<UnknownResponseTool>());
        }
    }
}
