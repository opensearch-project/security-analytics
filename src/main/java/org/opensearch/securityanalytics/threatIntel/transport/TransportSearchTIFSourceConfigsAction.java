/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.securityanalytics.threatIntel.transport;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.StepListener;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.settings.Settings;
import org.opensearch.commons.authuser.User;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings;
import org.opensearch.securityanalytics.transport.QueryUtils;
import org.opensearch.securityanalytics.threatIntel.action.SASearchTIFSourceConfigsAction;
import org.opensearch.securityanalytics.threatIntel.action.SASearchTIFSourceConfigsRequest;
import org.opensearch.securityanalytics.threatIntel.service.DefaultTifSourceConfigLoaderService;
import org.opensearch.securityanalytics.threatIntel.service.SATIFSourceConfigManagementService;
import org.opensearch.securityanalytics.transport.SecureTransportAction;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.securityanalytics.transport.PluginIndexSearchCheck;
import java.util.Optional;

public class TransportSearchTIFSourceConfigsAction extends HandledTransportAction<SASearchTIFSourceConfigsRequest, SearchResponse> implements SecureTransportAction {

    private static final Logger log = LogManager.getLogger(TransportSearchTIFSourceConfigsAction.class);

    private final ClusterService clusterService;

    private final Settings settings;
    private final DefaultTifSourceConfigLoaderService defaultTifSourceConfigLoaderService;

    private final ThreadPool threadPool;

    private volatile Boolean filterByEnabled;

    private final SATIFSourceConfigManagementService saTifConfigService;

    @Inject
    public TransportSearchTIFSourceConfigsAction(TransportService transportService,
                                                 ActionFilters actionFilters,
                                                 ClusterService clusterService,
                                                 final ThreadPool threadPool,
                                                 Settings settings,
                                                 DefaultTifSourceConfigLoaderService defaultTifSourceConfigLoaderService,
                                                 final SATIFSourceConfigManagementService saTifConfigService) {
        super(SASearchTIFSourceConfigsAction.NAME, transportService, actionFilters, SASearchTIFSourceConfigsRequest::new);
        this.clusterService = clusterService;
        this.threadPool = threadPool;
        this.settings = settings;
        this.defaultTifSourceConfigLoaderService = defaultTifSourceConfigLoaderService;
        this.filterByEnabled = SecurityAnalyticsSettings.FILTER_BY_BACKEND_ROLES.get(this.settings);
        this.clusterService.getClusterSettings().addSettingsUpdateConsumer(SecurityAnalyticsSettings.FILTER_BY_BACKEND_ROLES, this::setFilterByEnabled);
        this.saTifConfigService = saTifConfigService;
    }

    @Override
    protected void doExecute(Task task, SASearchTIFSourceConfigsRequest request, ActionListener<SearchResponse> actionListener) {
        // validate user
        User user = readUserFromThreadContext(this.threadPool);

        String validateBackendRoleMessage = validateUserBackendRoles(user, this.filterByEnabled);
        if (!"".equals(validateBackendRoleMessage)) {
            actionListener.onFailure(new OpenSearchStatusException("Do not have permissions to resource", RestStatus.FORBIDDEN));
            return;
        }

        SearchSourceBuilder source = request.getSearchSourceBuilder();
        if (source != null && source.query() != null && QueryUtils.containsTermsLookup(source.query())) {
            actionListener.onFailure(new OpenSearchStatusException(
                    "Terms lookup queries referencing external indices are not permitted", RestStatus.FORBIDDEN));
            return;
        }
        Optional<OpenSearchStatusException> refusal = PluginIndexSearchCheck.refusal(source, "threat intel source config");
        if (refusal.isPresent()) {{
            actionListener.onFailure(refusal.get());
            return;
        }}

        this.threadPool.getThreadContext().stashContext(); // stash context to make calls as admin client

        StepListener<Void> defaultTifConfigsLoadedListener;
        try {
            defaultTifConfigsLoadedListener = new StepListener<>();
            defaultTifSourceConfigLoaderService.createDefaultTifConfigsIfNotExists(defaultTifConfigsLoadedListener);
            defaultTifConfigsLoadedListener.whenComplete(res -> saTifConfigService.searchTIFSourceConfigs(request.getSearchSourceBuilder(), ActionListener.wrap(
                    r -> {
                        log.debug("Successfully listed all threat intel source configs");
                        actionListener.onResponse(r);
                    }, e -> {
                        log.error("Failed to list all threat intel source configs");
                        actionListener.onFailure(e);
                    }
            )), ex -> saTifConfigService.searchTIFSourceConfigs(request.getSearchSourceBuilder(), ActionListener.wrap(
                    r -> {
                        log.debug("Successfully listed all threat intel source configs");
                        actionListener.onResponse(r);
                    }, e -> {
                        log.error("Failed to list all threat intel source configs");
                        actionListener.onFailure(e);
                    }
            )));
        } catch (Exception e) {
            log.error("Failed to load default tif source configs. Moving on to list iocs", e);
            saTifConfigService.searchTIFSourceConfigs(request.getSearchSourceBuilder(), ActionListener.wrap(
                    r -> {
                        log.debug("Successfully listed all threat intel source configs");
                        actionListener.onResponse(r);
                    }, ex -> {
                        log.error("Failed to list all threat intel source configs");
                        actionListener.onFailure(e);
                    }));
        }
    }

    private void setFilterByEnabled(boolean filterByEnabled) {
        this.filterByEnabled = filterByEnabled;
    }

}
