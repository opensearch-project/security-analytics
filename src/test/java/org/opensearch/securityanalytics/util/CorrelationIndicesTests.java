/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.securityanalytics.util;

import org.apache.lucene.search.TotalHits;
import org.junit.After;
import org.junit.Before;
import org.opensearch.ResourceAlreadyExistsException;
import org.opensearch.Version;
import org.opensearch.action.DocWriteRequest;
import org.opensearch.action.admin.indices.create.CreateIndexRequest;
import org.opensearch.action.admin.indices.create.CreateIndexResponse;
import org.opensearch.action.bulk.BulkItemResponse;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.metadata.AliasMetadata;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.index.shard.ShardId;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.IndicesAdminClient;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Queue;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.IntStream;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.opensearch.securityanalytics.util.CorrelationIndices.CORRELATION_ALERT_INDEX;
import static org.opensearch.securityanalytics.util.CorrelationIndices.CORRELATION_HISTORY_INDEX_PATTERN;
import static org.opensearch.securityanalytics.util.CorrelationIndices.CORRELATION_HISTORY_WRITE_INDEX;
import static org.opensearch.securityanalytics.util.CorrelationIndices.CORRELATION_METADATA_INDEX;

/** Tests that no caller fails or starts too early while the correlation indices are being created. */
public class CorrelationIndicesTests extends OpenSearchTestCase {

    private static final String HISTORY_INDEX = ".opensearch-sap-correlation-history-1";

    private final Client client = mock(Client.class, RETURNS_DEEP_STUBS);
    private final ClusterService clusterService = mock(ClusterService.class);
    private final ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
    private final CorrelationIndices correlationIndices = new CorrelationIndices(client, clusterService);

    /** Requests that the cluster has received but not answered yet. */
    private final Queue<Runnable> pendingRequests = new ArrayDeque<>();
    private final Set<String> indices = new TreeSet<>();
    private final Set<String> metadataIds = new TreeSet<>();
    private final List<String> createRequests = new ArrayList<>();
    private Exception createFailure = null;
    private Exception alertIndexFailure = null;

    private int ready = 0;
    private final List<Exception> failures = new ArrayList<>();

    private String previousHistoryIndex;
    private boolean previousIndexUpdated;

    @Before
    public void setUpCluster() {
        previousHistoryIndex = IndexUtils.lastUpdatedCorrelationHistoryIndex;
        previousIndexUpdated = IndexUtils.correlationIndexUpdated;
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(threadContext);
        when(client.threadPool()).thenReturn(threadPool);
        when(clusterService.state()).thenAnswer(invocation -> clusterState());
        IndicesAdminClient indicesAdminClient = client.admin().indices();
        doAnswer(invocation -> {
            CreateIndexRequest request = invocation.getArgument(0);
            ActionListener<CreateIndexResponse> listener = invocation.getArgument(1);
            String index = request.index().equals(CORRELATION_HISTORY_INDEX_PATTERN) ? HISTORY_INDEX : request.index();
            createRequests.add(index);
            pendingRequests.add(() -> {
                if (createFailure != null) {
                    listener.onFailure(createFailure);
                } else if (alertIndexFailure != null && index.equals(CORRELATION_ALERT_INDEX)) {
                    listener.onFailure(alertIndexFailure);
                } else if (indices.add(index)) {
                    listener.onResponse(new CreateIndexResponse(true, true, index));
                } else {
                    listener.onFailure(new ResourceAlreadyExistsException("index [" + index + "] already exists"));
                }
            });
            return null;
        }).when(indicesAdminClient).create(any(CreateIndexRequest.class), any());
        doAnswer(invocation -> {
            BulkRequest request = invocation.getArgument(0);
            ActionListener<BulkResponse> listener = invocation.getArgument(1);
            pendingRequests.add(() -> listener.onResponse(new BulkResponse(request.requests().stream().map(this::addMetadata).toArray(BulkItemResponse[]::new), 1L)));
            return null;
        }).when(client).bulk(any(), any());
        doAnswer(invocation -> {
            ActionListener<SearchResponse> listener = invocation.getArgument(1);
            pendingRequests.add(() -> {
                SearchHit[] hits = metadataIds.stream().limit(1).map(id -> new SearchHit(0, id, null, null)).toArray(SearchHit[]::new);
                SearchResponse response = mock(SearchResponse.class);
                when(response.getHits()).thenReturn(new SearchHits(hits, new TotalHits(metadataIds.size(), TotalHits.Relation.EQUAL_TO), 1.0f));
                listener.onResponse(response);
            });
            return null;
        }).when(client).search(any(), any());
    }

    @After
    public void resetIndexUtils() {
        IndexUtils.lastUpdatedCorrelationHistoryIndex = previousHistoryIndex;
        IndexUtils.correlationIndexUpdated = previousIndexUpdated;
    }

    public void testParallelCallersWaitForOneSetup() {
        IntStream.range(0, 10).forEach(i -> ensureIndicesExist());
        while (!pendingRequests.isEmpty()) {
            assertEquals("callers must wait until everything exists", 0, ready);
            pendingRequests.remove().run();
            if (!pendingRequests.isEmpty()) {
                ensureIndicesExist(); // a finding which arrives in the middle of the setup
            }
        }

        assertEquals(List.of(CORRELATION_METADATA_INDEX, CORRELATION_ALERT_INDEX, HISTORY_INDEX), createRequests);
        assertEquals(Set.of("root", "score"), metadataIds);
        assertEquals(13, ready);
        assertEquals(List.of(), failures);

        ensureIndicesExist();
        assertEquals(14, ready);
        assertTrue(pendingRequests.isEmpty());
    }

    public void testIndicesCreatedByAnotherNode() {
        ensureIndicesExist();
        // The other node is one step ahead all the time
        indices.add(CORRELATION_METADATA_INDEX);
        metadataIds.addAll(Set.of("root", "score"));
        pendingRequests.remove().run();
        pendingRequests.remove().run();
        indices.add(CORRELATION_ALERT_INDEX);
        pendingRequests.remove().run();
        indices.add(HISTORY_INDEX);
        pendingRequests.remove().run();

        assertEquals(1, ready);
        assertEquals(List.of(), failures);
        assertEquals(Set.of("root", "score"), metadataIds);
    }

    public void testExistingMetadataIsKept() {
        indices.addAll(Set.of(CORRELATION_METADATA_INDEX, CORRELATION_ALERT_INDEX));
        metadataIds.add("generated-id");

        ensureIndicesExist();
        answerRequests();

        assertEquals(List.of(HISTORY_INDEX), createRequests);
        assertEquals(Set.of("generated-id"), metadataIds);
        assertEquals(1, ready);
    }

    public void testMissingAlertIndexIsCreated() {
        indices.addAll(Set.of(CORRELATION_METADATA_INDEX, HISTORY_INDEX));
        metadataIds.addAll(Set.of("root", "score"));

        ensureIndicesExist();
        answerRequests();

        assertEquals(List.of(CORRELATION_ALERT_INDEX), createRequests);
        assertEquals(1, ready);
    }

    public void testFindingsAreCorrelatedWithoutAlertIndex() {
        alertIndexFailure = new IllegalStateException("no alert index");
        ensureIndicesExist();
        answerRequests();

        assertTrue(indices.contains(HISTORY_INDEX));
        assertEquals(1, ready);
        assertEquals(List.of(), failures);
    }

    public void testFailedSetupIsReportedAndTriedAgain() {
        createFailure = new IllegalStateException("no cluster manager");
        ensureIndicesExist();
        ensureIndicesExist();
        answerRequests();
        assertEquals(List.of(createFailure, createFailure), failures);
        assertEquals(0, ready);

        createFailure = null;
        ensureIndicesExist();
        answerRequests();
        assertEquals(1, ready);
        assertEquals(2, failures.size());
    }

    public void testCallersKeepTheirThreadContext() {
        List<String> users = new ArrayList<>();
        for (String user : List.of("first", "second")) {
            try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
                threadContext.putTransient("user", user);
                correlationIndices.ensureCorrelationIndicesExist(TimeValue.timeValueSeconds(10), 1L,
                        ActionListener.wrap(r -> users.add(threadContext.getTransient("user")), failures::add));
            }
        }
        answerRequests();
        assertEquals(List.of("first", "second"), users);
    }

    private void ensureIndicesExist() {
        correlationIndices.ensureCorrelationIndicesExist(TimeValue.timeValueSeconds(10), 1L, ActionListener.wrap(r -> ++ready, failures::add));
    }

    private void answerRequests() {
        while (!pendingRequests.isEmpty()) {
            pendingRequests.remove().run();
        }
    }

    private BulkItemResponse addMetadata(DocWriteRequest<?> request) {
        assertEquals(DocWriteRequest.OpType.CREATE, request.opType());
        if (metadataIds.add(request.id())) {
            return new BulkItemResponse(0, request.opType(), new IndexResponse(new ShardId(request.index(), "uuid", 0), request.id(), 1L, 1L, 1L, true));
        }
        return new BulkItemResponse(0, request.opType(),
                new BulkItemResponse.Failure(request.index(), request.id(), new IllegalStateException("document already exists"), RestStatus.CONFLICT));
    }

    private ClusterState clusterState() {
        Metadata.Builder metadata = Metadata.builder();
        for (String index : indices) {
            IndexMetadata.Builder builder = IndexMetadata.builder(index)
                    .settings(Settings.builder().put(IndexMetadata.SETTING_VERSION_CREATED, Version.CURRENT))
                    .numberOfShards(1).numberOfReplicas(0);
            if (index.equals(HISTORY_INDEX)) {
                builder.putAlias(AliasMetadata.builder(CORRELATION_HISTORY_WRITE_INDEX));
            }
            metadata.put(builder);
        }
        return ClusterState.builder(ClusterName.DEFAULT).metadata(metadata).build();
    }
}
