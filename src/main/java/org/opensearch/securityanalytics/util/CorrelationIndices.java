/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.securityanalytics.util;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchStatusException;
import org.opensearch.ResourceAlreadyExistsException;
import org.opensearch.action.StepListener;
import org.opensearch.action.admin.indices.alias.Alias;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.core.action.ActionListener;
import org.opensearch.action.admin.indices.create.CreateIndexRequest;
import org.opensearch.action.admin.indices.create.CreateIndexResponse;
import org.opensearch.action.bulk.BulkItemResponse;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.support.ContextPreservingActionListener;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.CheckedConsumer;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.transport.client.Client;

import java.io.IOException;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

import static org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings.maxSystemIndexReplicas;
import static org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings.minSystemIndexReplicas;

public class CorrelationIndices {

    private static final Logger log = LogManager.getLogger(CorrelationIndices.class);

    public static final String CORRELATION_METADATA_INDEX = ".opensearch-sap-correlation-metadata";
    public static final String CORRELATION_HISTORY_INDEX_PATTERN = "<.opensearch-sap-correlation-history-{now/d}-1>";

    public static final String CORRELATION_HISTORY_INDEX_PATTERN_REGEXP = ".opensearch-sap-correlation-history*";

    public static final String CORRELATION_HISTORY_WRITE_INDEX = ".opensearch-sap-correlation-history-write";

    public static final String CORRELATION_ALERT_INDEX = ".opensearch-sap-correlation-alerts";
    public static final long FIXED_HISTORICAL_INTERVAL = 24L * 60L * 60L * 20L * 1000L;

    private final Client client;

    private final ClusterService clusterService;

    /** Callers waiting for the setup that is running on this node, or null if none is running. */
    private List<ActionListener<Void>> setupListeners;

    public CorrelationIndices(Client client, ClusterService clusterService) {
        this.client = client;
        this.clusterService = clusterService;
    }

    public static String correlationMappings() throws IOException {
        return new String(Objects.requireNonNull(CorrelationIndices.class.getClassLoader().getResourceAsStream("mappings/correlation.json")).readAllBytes(), Charset.defaultCharset());
    }

    /**
     * Creates the correlation indices if they do not exist yet. Findings are correlated in parallel, so many callers can get here
     * at the same time: one of them does the setup and the others wait for it. The history index is created last, so once it
     * exists the metadata which findings need is there as well.
     */
    public void ensureCorrelationIndicesExist(TimeValue indexTimeout, long setupTimestamp, ActionListener<Void> listener) {
        if (correlationIndexExists() && correlationMetadataIndexExists() && correlationAlertIndexExists()) {
            listener.onResponse(null);
            return;
        }

        ActionListener<Void> setupListener = ContextPreservingActionListener.wrapPreservingContext(listener, client.threadPool().getThreadContext());
        synchronized (this) {
            if (setupListeners != null) {
                setupListeners.add(setupListener);
                return;
            }
            setupListeners = new ArrayList<>(List.of(setupListener));
        }

        setupCorrelationIndices(indexTimeout, setupTimestamp, new ActionListener<>() {
            @Override
            public void onResponse(Void response) {
                ActionListener.onResponse(takeSetupListeners(), response);
            }

            @Override
            public void onFailure(Exception e) {
                ActionListener.onFailure(takeSetupListeners(), e);
            }
        });
    }

    private synchronized List<ActionListener<Void>> takeSetupListeners() {
        List<ActionListener<Void>> listeners = setupListeners;
        setupListeners = null;
        return listeners == null ? List.of() : listeners;
    }

    private void setupCorrelationIndices(TimeValue indexTimeout, long setupTimestamp, ActionListener<Void> listener) {
        StepListener<Void> metadataIndexStep = new StepListener<>();
        StepListener<Void> metadataStep = new StepListener<>();
        StepListener<Void> alertIndexStep = new StepListener<>();

        boolean metadataIndexExists = correlationMetadataIndexExists();
        createIfMissing(metadataIndexExists, this::initCorrelationMetadataIndex, IndexUtils::correlationMetadataIndexUpdated, metadataIndexStep);
        metadataIndexStep.whenComplete(r -> {
            if (metadataIndexExists) {
                addMissingMetadata(indexTimeout, setupTimestamp, metadataStep);
            } else {
                addMetadata(indexTimeout, setupTimestamp, metadataStep);
            }
        }, listener::onFailure);
        metadataStep.whenComplete(r -> createIfMissing(correlationAlertIndexExists(), this::initCorrelationAlertIndex,
                IndexUtils::correlationAlertIndexUpdated, ActionListener.wrap(alertIndexStep::onResponse, e -> {
                    log.error("Failed to create the correlation alert index", e);
                    alertIndexStep.onResponse(null); // findings can be correlated without it
                })), listener::onFailure);
        alertIndexStep.whenComplete(r -> createIfMissing(correlationIndexExists(), this::initCorrelationIndex, () -> {
            IndexUtils.correlationIndexUpdated();
            IndexUtils.lastUpdatedCorrelationHistoryIndex = IndexUtils.getIndexNameWithAlias(clusterService.state(), CORRELATION_HISTORY_WRITE_INDEX);
        }, listener), listener::onFailure);
    }

    /** An index that another node has created in the meantime counts as success. */
    private void createIfMissing(boolean exists, CheckedConsumer<ActionListener<CreateIndexResponse>, IOException> create, Runnable onCreated, ActionListener<Void> listener) {
        if (exists) {
            listener.onResponse(null);
            return;
        }
        ActionListener<CreateIndexResponse> createListener = ActionListener.wrap(response -> {
            if (!response.isAcknowledged()) {
                throw new OpenSearchStatusException("Failed to create index " + response.index(), RestStatus.INTERNAL_SERVER_ERROR);
            }
            onCreated.run();
            listener.onResponse(null);
        }, e -> {
            if (ExceptionsHelper.unwrapCause(e) instanceof ResourceAlreadyExistsException) {
                listener.onResponse(null);
            } else {
                listener.onFailure(e);
            }
        });
        try {
            create.accept(createListener);
        } catch (Exception e) {
            listener.onFailure(e);
        }
    }

    private void addMissingMetadata(TimeValue indexTimeout, long setupTimestamp, ActionListener<Void> listener) {
        SearchRequest searchRequest = new SearchRequest(CORRELATION_METADATA_INDEX).source(new SearchSourceBuilder().size(1).fetchSource(false));
        client.search(searchRequest, ActionListener.wrap(response -> {
            if (response.getHits().getHits().length > 0) {
                listener.onResponse(null);
            } else {
                addMetadata(indexTimeout, setupTimestamp, listener);
            }
        }, listener::onFailure));
    }

    private void addMetadata(TimeValue indexTimeout, long setupTimestamp, ActionListener<Void> listener) throws IOException {
        setupCorrelationIndex(indexTimeout, setupTimestamp, ActionListener.wrap(response -> {
            // The IDs are fixed, so a conflict means that another node has already added the document
            boolean failed = Arrays.stream(response.getItems()).filter(BulkItemResponse::isFailed)
                    .anyMatch(item -> item.getFailure().getStatus() != RestStatus.CONFLICT);
            if (failed) {
                throw new OpenSearchStatusException(response.buildFailureMessage(), RestStatus.INTERNAL_SERVER_ERROR);
            }
            listener.onResponse(null);
        }, listener::onFailure));
    }

    public void initCorrelationIndex(ActionListener<CreateIndexResponse> actionListener) throws IOException {
        if (!correlationIndexExists()) {
            Settings indexSettings = Settings.builder()
                    .put("index.hidden", true)
                    .put("index.correlation", true)
                    .put(IndexMetadata.SETTING_NUMBER_OF_SHARDS, 1)
                    .put("index.auto_expand_replicas", minSystemIndexReplicas + "-" + maxSystemIndexReplicas)
                    .build();
            CreateIndexRequest indexRequest = new CreateIndexRequest(CORRELATION_HISTORY_INDEX_PATTERN)
                    .mapping(correlationMappings())
                    .settings(indexSettings);
            indexRequest.alias(new Alias(CORRELATION_HISTORY_WRITE_INDEX));
            client.admin().indices().create(indexRequest, actionListener);
        } else {
            actionListener.onResponse(new CreateIndexResponse(true, true, CORRELATION_HISTORY_INDEX_PATTERN));
        }
    }

    public void initCorrelationMetadataIndex(ActionListener<CreateIndexResponse> actionListener) throws IOException {
        if (!correlationMetadataIndexExists()) {
            Settings indexSettings = Settings.builder()
                    .put("index.hidden", true)
                    .put("index.correlation", true)
                    .put(IndexMetadata.SETTING_NUMBER_OF_SHARDS, 1)
                    .put("index.auto_expand_replicas", minSystemIndexReplicas + "-" + maxSystemIndexReplicas)
                    .build();
            CreateIndexRequest indexRequest = new CreateIndexRequest(CORRELATION_METADATA_INDEX)
                    .mapping(correlationMappings())
                    .settings(indexSettings);
            client.admin().indices().create(indexRequest, actionListener);
        } else {
            actionListener.onResponse(new CreateIndexResponse(true, true, CORRELATION_METADATA_INDEX));
        }
    }

    public boolean correlationIndexExists() {
        ClusterState clusterState = clusterService.state();
        return clusterState.metadata().hasAlias(CORRELATION_HISTORY_WRITE_INDEX);
    }

    public boolean correlationMetadataIndexExists() {
        ClusterState clusterState = clusterService.state();
        return clusterState.metadata().hasIndex(CORRELATION_METADATA_INDEX);
    }

    public boolean correlationAlertIndexExists() {
        ClusterState clusterState = clusterService.state();
        return clusterState.metadata().hasIndex(CORRELATION_ALERT_INDEX);
    }

    public void setupCorrelationIndex(TimeValue indexTimeout, Long setupTimestamp, ActionListener<BulkResponse> listener) throws IOException {
        try {
            long currentTimestamp = System.currentTimeMillis();
            XContentBuilder builder = XContentFactory.jsonBuilder().startObject();
            builder.field("root", true);
            builder.field("counter", 0L);
            builder.field("finding1", "");
            builder.field("finding2", "");
            builder.field("logType", "");
            builder.field("timestamp", currentTimestamp);
            builder.field("scoreTimestamp", 0L);
            builder.endObject();

            IndexRequest indexRequest = new IndexRequest(CORRELATION_METADATA_INDEX)
                    .id("root")
                    .create(true)
                    .source(builder)
                    .timeout(indexTimeout);

            XContentBuilder scoreBuilder = XContentFactory.jsonBuilder().startObject();
            scoreBuilder.field("scoreTimestamp", setupTimestamp);
            scoreBuilder.field("root", false);
            scoreBuilder.endObject();

            IndexRequest scoreIndexRequest = new IndexRequest(CORRELATION_METADATA_INDEX)
                    .id("score")
                    .create(true)
                    .source(scoreBuilder)
                    .timeout(indexTimeout);

            BulkRequest bulkRequest = new BulkRequest();
            bulkRequest.add(indexRequest);
            bulkRequest.add(scoreIndexRequest);
            bulkRequest.setRefreshPolicy(WriteRequest.RefreshPolicy.IMMEDIATE);


            client.bulk(bulkRequest, listener);
        } catch (IOException ex) {
            log.error(ex);
            throw ex;
        }
    }

    public static String correlationAlertIndexMappings() throws IOException {
        return new String(Objects.requireNonNull(CorrelationIndices.class.getClassLoader().getResourceAsStream("mappings/correlation_alert_mapping.json")).readAllBytes(), Charset.defaultCharset());
    }
    public void initCorrelationAlertIndex(ActionListener<CreateIndexResponse> actionListener) throws IOException {
        Settings correlationAlertSettings = Settings.builder()
                .put("index.hidden", true)
                .put(IndexMetadata.SETTING_NUMBER_OF_SHARDS, 1)
                .put("index.auto_expand_replicas", minSystemIndexReplicas + "-" + maxSystemIndexReplicas)
                .build();
        CreateIndexRequest indexRequest = new CreateIndexRequest(CORRELATION_ALERT_INDEX)
                .mapping(correlationAlertIndexMappings())
                .settings(correlationAlertSettings);
        client.admin().indices().create(indexRequest, actionListener);
    }
}