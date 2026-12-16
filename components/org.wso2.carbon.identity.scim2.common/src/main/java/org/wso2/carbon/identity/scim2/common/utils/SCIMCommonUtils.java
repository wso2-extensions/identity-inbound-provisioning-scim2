/*
 * Copyright (c) 2017-2024, WSO2 LLC. (http://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.scim2.common.utils;

import org.apache.commons.collections.MapUtils;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.CarbonConstants;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.application.authentication.framework.util.FrameworkUtils;
import org.wso2.carbon.identity.claim.metadata.mgt.ClaimMetadataHandler;
import org.wso2.carbon.identity.claim.metadata.mgt.ClaimMetadataManagementService;
import org.wso2.carbon.identity.claim.metadata.mgt.exception.ClaimMetadataException;
import org.wso2.carbon.identity.claim.metadata.mgt.model.ExternalClaim;
import org.wso2.carbon.identity.claim.metadata.mgt.model.LocalClaim;
import org.wso2.carbon.identity.claim.metadata.mgt.util.ClaimConstants;
import org.wso2.carbon.identity.configuration.mgt.core.exception.ConfigurationManagementException;
import org.wso2.carbon.identity.configuration.mgt.core.model.Attribute;
import org.wso2.carbon.identity.configuration.mgt.core.model.Resource;
import org.wso2.carbon.identity.core.ServiceURLBuilder;
import org.wso2.carbon.identity.core.URLBuilderException;
import org.wso2.carbon.identity.core.context.IdentityContext;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.handler.event.account.lock.constants.AccountConstants;
import org.wso2.carbon.identity.organization.management.service.exception.OrganizationManagementException;
import org.wso2.carbon.identity.organization.management.service.model.BasicOrganization;
import org.wso2.carbon.identity.organization.management.service.util.OrganizationManagementUtil;
import org.wso2.carbon.identity.organization.management.service.util.Utils;
import org.wso2.carbon.identity.role.mgt.core.IdentityRoleManagementException;
import org.wso2.carbon.identity.role.mgt.core.util.UserIDResolver;
import org.wso2.carbon.identity.scim2.common.cache.SCIMAgentAttributeSchemaCache;
import org.wso2.carbon.identity.scim2.common.cache.SCIMCustomAttributeSchemaCache;
import org.wso2.carbon.identity.scim2.common.cache.SCIMSystemAttributeSchemaCache;
import org.wso2.carbon.identity.scim2.common.exceptions.IdentitySCIMException;
import org.wso2.carbon.identity.scim2.common.group.SCIMGroupHandler;
import org.wso2.carbon.identity.scim2.common.internal.component.SCIMCommonComponentHolder;
import org.wso2.carbon.user.core.UserCoreConstants;
import org.wso2.carbon.user.core.UserStoreException;
import org.wso2.carbon.user.core.UserStoreManager;
import org.wso2.carbon.user.core.util.UserCoreUtil;
import org.wso2.carbon.utils.multitenancy.MultitenantConstants;
import org.wso2.charon3.core.attributes.SCIMCustomAttribute;
import org.wso2.charon3.core.config.SCIMAgentSchemaExtensionBuilder;
import org.wso2.charon3.core.config.SCIMCustomSchemaExtensionBuilder;
import org.wso2.charon3.core.config.SCIMSystemSchemaExtensionBuilder;
import org.wso2.charon3.core.config.SCIMUserSchemaExtensionBuilder;
import org.wso2.charon3.core.exceptions.BadRequestException;
import org.wso2.charon3.core.exceptions.CharonException;
import org.wso2.charon3.core.exceptions.InternalErrorException;
import org.wso2.charon3.core.protocol.ResponseCodeConstants;
import org.wso2.charon3.core.schema.AttributeSchema;
import org.wso2.charon3.core.schema.SCIMConstants;
import org.wso2.charon3.core.utils.AttributeUtil;

import java.text.SimpleDateFormat;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants.ME_ENDPOINT_EXTENDED_NOT_UPDATABLE_CLAIMS;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants.ME_ENDPOINT_NOT_UPDATABLE_CLAIMS;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants.APIVersion.V1;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants.APIVersion.V2;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants.APIVersion.V3;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants.DEFAULT_ROLE_API_VERSION_FOR_REF;

/**
 * This class is to be used as a Util class for SCIM common things.
 * TODO:rename class name.
 */
public class SCIMCommonUtils {

    private static final Log log = LogFactory.getLog(SCIMCommonUtils.class);

    /**
     * Since we need perform provisioning through UserOperationEventListener implementation -
     * SCIMUserOperationListener- there can be cases where multiple methods in the listener are
     * called for same operation - such as when adding a user with claims, both postAddUserListener
     * as well as setClaimValuesListener are called. But we do not need setClaimValuesLister to be
     * called at user creation - it is supposed to do provisioning at user update. So we make use of
     * this thread local variable to skip the second lister.
     */
    private static ThreadLocal<Boolean> threadLocalToSkipSetUserClaimsListeners = new ThreadLocal<>();
    /**
     * Provisioning to other providers is initiated at SCIMUserOperationListener which is invoked
     * by UserStoreManager. It doesn't have any clue about through which path the user management operation
     * came. If it came through SCIMEndPoint, we treat it differently when deciding SCIMConsumerId.
     * Therefore we need this thread local to signal the SCIMUserOperationListener to take the decision.
     */
    private static ThreadLocal<Boolean> threadLocalIsManagedThroughSCIMEP = new ThreadLocal<>();

    /**
     * ThreadLocal to indicate if the agent flow is managed through SCIM.
     */
    private static ThreadLocal<Boolean> threadLocalIsSCIMAgentFlow = new ThreadLocal<>();

    /**
     * ThreadLocal to indicate if the request is a PATCH request to the /scim2/Me endpoint.
     */
    private static ThreadLocal<Boolean> threadLocalIsMeEndpointPatchRequest = new ThreadLocal<>();

    public static String getSCIMUserURL(String id) {
        // If getThreadLocalIsSCIMAgentFlow() is true, then we need to use the Agent URL for the user.
        if (Boolean.TRUE.equals(getThreadLocalIsSCIMAgentFlow())) {
            return StringUtils.isNotBlank(id) ? getSCIMAgentURL() + SCIMCommonConstants.URL_SEPERATOR + id : null;
        } else {
            return StringUtils.isNotBlank(id) ? getSCIMUserURL() + SCIMCommonConstants.URL_SEPERATOR + id : null;
        }
    }

    public static String getSCIMGroupURL(String id) {
        return StringUtils.isNotBlank(id) ? getSCIMGroupURL() + SCIMCommonConstants.URL_SEPERATOR + id : null;
    }

    public static String getSCIMRoleURL(String id) {

        return StringUtils.isNotBlank(id) ? getSCIMRoleURL() + SCIMCommonConstants.URL_SEPERATOR + id : null;
    }

    public static String getSCIMRoleV2URL(String id) {

        return StringUtils.isNotBlank(id) ? getSCIMRoleV2URL() + SCIMCommonConstants.URL_SEPERATOR + id : null;
    }

    /**
     * Get the default scim role URL based on the configured role API version.
     *
     * @param id The ID of the role.
     * @return The default SCIM Role URL with the given ID, or null if the ID is blank.
     */
    public static String getDefaultSCIMRoleURL(String id) {

        String roleAPIVersion = IdentityUtil.getProperty(DEFAULT_ROLE_API_VERSION_FOR_REF);
        String roleURL = getSCIMRoleV3URL();
        if (StringUtils.isNotBlank(roleAPIVersion)) {
            if (V1.getVersion().equals(roleAPIVersion)) {
                roleURL = getSCIMRoleURL();
            } else if (V2.getVersion().equals(roleAPIVersion)) {
                roleURL = getSCIMRoleV2URL();
            } else if (V3.getVersion().equals(roleAPIVersion)) {
                roleURL = getSCIMRoleV3URL();
            } else {
                if (log.isDebugEnabled()) {
                    log.debug("The configured role API version: " + roleAPIVersion + " is not valid. " +
                            "Hence using the v3 role API version.");
                    roleURL = getSCIMRoleV3URL();
                }
            }
        }

        return StringUtils.isNotBlank(id) ? roleURL + SCIMCommonConstants.URL_SEPERATOR + id : null;
    }

    public static String getSCIMRoleURLWithVersion(String id, String scimVersion) {

        return StringUtils.isNotBlank(id) ? getSCIMRoleURLWithVersion(scimVersion)
                + SCIMCommonConstants.URL_SEPERATOR + id : null;
    }

    public static String getSCIMServiceProviderConfigURL(String id) {
        return getSCIMServiceProviderConfigURL() ;
    }

    /*Handling ThreadLocals*/

    public static String getSCIMUserURL() {

        String scimURL = getSCIMURL(true);
        return scimURL + SCIMCommonConstants.USERS;
    }

    public static String getSCIMGroupURL() {

        String scimURL = getSCIMURL(true);
        return scimURL + SCIMCommonConstants.GROUPS;
    }

    public static String getSCIMRoleURL() {

        String scimURL = getSCIMURL(false);
        return scimURL + SCIMCommonConstants.ROLES;
    }

    public static String getSCIMRoleV2URL() {

        String scimURL = getSCIMURL(true);
        return scimURL + SCIMCommonConstants.ROLES_V2;
    }

    public static String getSCIMRoleV3URL() {

        String scimURL = getSCIMURL(true);
        return scimURL + SCIMCommonConstants.ROLES_V3;
    }

    public static String getSCIMRoleURLWithVersion(String scimVersion) {

        String scimURL = getSCIMURL(true);
        return scimURL + "/" + scimVersion + SCIMCommonConstants.ROLES;
    }

    public static String getSCIMAgentURL() {

        String scimURL = getSCIMURL(true);
        return scimURL + SCIMCommonConstants.AGENTS_ENDPOINT;
    }

    public static String getApplicationRefURL(String id) {

        String applicationURL;
        String path = "/api/server/v1/applications";
        try {
            if (IdentityTenantUtil.isTenantQualifiedUrlsEnabled()) {
                applicationURL = ServiceURLBuilder.create().addPath(path).build()
                        .getAbsolutePublicURL();
            } else {
                applicationURL = getURLIfTenantQualifiedURLDisabled(path);
            }
            return StringUtils.isNotBlank(id) ? applicationURL + SCIMCommonConstants.URL_SEPERATOR + id : null;
        } catch (URLBuilderException e) {
            if (log.isDebugEnabled()) {
                log.debug("Error occurred while building the application endpoint with tenant/organization " +
                        "qualified URL.", e);
            }
            return null;
        }
    }

    public static String getIdpGroupURL(String idpId, String groupId) {

        String idpGroupURL;
        String path = "/api/server/v1/identity-providers";
        try {
            if (IdentityTenantUtil.isTenantQualifiedUrlsEnabled()) {
                idpGroupURL = ServiceURLBuilder.create().addPath(path).build()
                        .getAbsolutePublicURL();
            } else {
                idpGroupURL = getURLIfTenantQualifiedURLDisabled(path);
            }
            return StringUtils.isNotBlank(idpId) && StringUtils.isNotBlank(groupId) ?
                    new StringBuilder().append(idpGroupURL).append(SCIMCommonConstants.URL_SEPERATOR).append(idpId)
                            .append(SCIMCommonConstants.URL_SEPERATOR).append(groupId).toString() : null;
        } catch (URLBuilderException e) {
            if (log.isDebugEnabled()) {
                log.debug("Error occurred while building the identity provider's group endpoint with " +
                                "tenant/organization qualified URL.", e);
            }
            return null;
        }
    }

    public static String getPermissionRefURL(String apiId, String permissionName) {

        String apiResourceURL;
        String apiResourcePath = "/api/server/v1/api-resources";
        try {
            if (IdentityTenantUtil.isTenantQualifiedUrlsEnabled()) {
                apiResourceURL = ServiceURLBuilder.create().addPath(apiResourcePath).build()
                        .getAbsolutePublicURL();
            } else {
                apiResourceURL = getURLIfTenantQualifiedURLDisabled(apiResourcePath);
            }
            return StringUtils.isNotBlank(apiId) && StringUtils.isNotBlank(permissionName) ?
                    new StringBuilder().append(apiResourceURL).append(SCIMCommonConstants.URL_SEPERATOR).append(apiId)
                            .append(SCIMCommonConstants.URL_SEPERATOR).append("scopes")
                            .append(SCIMCommonConstants.URL_SEPERATOR).append(permissionName).toString() : null;
        } catch (URLBuilderException e) {
            if (log.isDebugEnabled()) {
                log.debug("Error occurred while building the application endpoint with tenant/organization " +
                        "qualified URL.", e);
            }
            return null;
        }
    }

    private static String getURLIfTenantQualifiedURLDisabled(String resourcePath) throws URLBuilderException {

        String serverUrl = ServiceURLBuilder.create().build().getAbsolutePublicURL();
        String tenantDomain = getTenantDomainFromContext();
        if (isNotASuperTenantFlow(tenantDomain)) {
            return serverUrl + "/t/" + tenantDomain + resourcePath;
        }
        return serverUrl + resourcePath;
    }

    public static String getTenantDomainFromContext() {

        String tenantDomain = IdentityTenantUtil.getTenantDomainFromContext();
        if (StringUtils.isBlank(tenantDomain)) {
            tenantDomain = PrivilegedCarbonContext.getThreadLocalCarbonContext().getTenantDomain();
        }
        return tenantDomain;
    }

    private static String getSCIMURL(boolean organizationRoutingSupported) {

        String scimURL;
        try {
            if (IdentityTenantUtil.isTenantQualifiedUrlsEnabled()) {
                scimURL = ServiceURLBuilder.create().addPath(SCIMCommonConstants.SCIM2_ENDPOINT).build()
                        .getAbsolutePublicURL();
            } else {
                String serverUrl = ServiceURLBuilder.create().build().getAbsolutePublicURL();
                String tenantDomain = getTenantDomainFromContext();
                if (isNotASuperTenantFlow(tenantDomain)) {
                    scimURL = serverUrl + "/t/" + tenantDomain + SCIMCommonConstants.SCIM2_ENDPOINT;
                } else {
                    scimURL = serverUrl + SCIMCommonConstants.SCIM2_ENDPOINT;
                }
            }
            return scimURL;
        } catch (URLBuilderException e) {
            if (log.isDebugEnabled()) {
                log.debug("Error occurred while building the SCIM2 endpoint with tenant/organization " +
                        "qualified URL.", e);
            }
            // Fallback to legacy approach during error scenarios to maintain backward compatibility.
            return getSCIMURLLegacy(organizationRoutingSupported);
        }
    }

    private static String getSCIMURLLegacy(boolean organizationRoutingSupported) {

        String scimURL;
        String tenantDomain = PrivilegedCarbonContext.getThreadLocalCarbonContext().getTenantDomain();
        if (isNotASuperTenantFlow(tenantDomain)) {
            String organizationId = PrivilegedCarbonContext.getThreadLocalCarbonContext().getOrganizationId();
            if (organizationRoutingSupported && StringUtils.isNotBlank(organizationId)) {
                scimURL = IdentityUtil.getServerURL(
                        SCIMCommonConstants.ORGANIZATION_PATH_PARAM + organizationId +
                                SCIMCommonConstants.SCIM2_ENDPOINT, true, true);
            } else {
                scimURL = IdentityUtil.getServerURL(
                        SCIMCommonConstants.TENANT_URL_SEPERATOR + tenantDomain + SCIMCommonConstants.SCIM2_ENDPOINT,
                        true, true);
            }
        } else {
            scimURL = IdentityUtil.getServerURL(SCIMCommonConstants.SCIM2_ENDPOINT, true, true);
        }
        return scimURL;
    }

    private static boolean isNotASuperTenantFlow(String tenantDomain) {
        return !MultitenantConstants.SUPER_TENANT_DOMAIN_NAME.equals(tenantDomain);
    }

    public static String getSCIMServiceProviderConfigURL() {

        String scimURL = getSCIMURL(false);
        String scimServiceProviderConfig = scimURL + SCIMCommonConstants.SERVICE_PROVIDER_CONFIG;
        return scimServiceProviderConfig;
    }

    public static String getSCIMResourceTypeURL() {

        String scimURL = getSCIMURL(false);
        String scimResourceType = scimURL + SCIMCommonConstants.RESOURCE_TYPE;
        return scimResourceType;
    }

    public static String getGroupNameWithDomain(String groupName) {

        if (groupName == null) {
            return null;
        }

        if (groupName.indexOf(CarbonConstants.DOMAIN_SEPARATOR) > 0) {
            return groupName;
        } else {
            return IdentityUtil.getPrimaryDomainName()
                    + CarbonConstants.DOMAIN_SEPARATOR + groupName;
        }
    }

    public static String getPrimaryFreeGroupName(String groupName) {

        if (groupName == null) {
            return null;
        }

        int index = groupName.indexOf(CarbonConstants.DOMAIN_SEPARATOR);

        // Check whether we have a secondary UserStoreManager setup.
        if (index > 0) {
            // Using the short-circuit. User name comes with the domain name.
            String domain = groupName.substring(0, index);
            if (UserCoreConstants.PRIMARY_DEFAULT_DOMAIN_NAME.equals(domain)) {
                return groupName.substring(index + 1);
            }
        }
        return groupName;
    }

    public static void unsetThreadLocalToSkipSetUserClaimsListeners() {
        threadLocalToSkipSetUserClaimsListeners.remove();
    }

    public static Boolean getThreadLocalToSkipSetUserClaimsListeners() {
        return threadLocalToSkipSetUserClaimsListeners.get();
    }

    public static void setThreadLocalToSkipSetUserClaimsListeners(Boolean value) {
        threadLocalToSkipSetUserClaimsListeners.set(value);
    }

    public static void unsetThreadLocalIsManagedThroughSCIMEP() {
        threadLocalIsManagedThroughSCIMEP.remove();
    }

    public static Boolean getThreadLocalIsManagedThroughSCIMEP() {
        return threadLocalIsManagedThroughSCIMEP.get();
    }

    public static void setThreadLocalIsManagedThroughSCIMEP(Boolean value) {
        threadLocalIsManagedThroughSCIMEP.set(value);
    }

    public static void unsetThreadLocalIsSCIMAgentFlow() {

        threadLocalIsSCIMAgentFlow.remove();
    }

    public static Boolean getThreadLocalIsSCIMAgentFlow() {

        return threadLocalIsSCIMAgentFlow.get();
    }

    public static void setThreadLocalIsSCIMAgentFlow(Boolean value) {

        threadLocalIsSCIMAgentFlow.set(value);
    }

    public static void unsetThreadLocalIsMeEndpointPatchRequest() {

        threadLocalIsMeEndpointPatchRequest.remove();
    }

    public static Boolean getThreadLocalIsMeEndpointPatchRequest() {

        return threadLocalIsMeEndpointPatchRequest.get();
    }

    public static void setThreadLocalIsMeEndpointPatchRequest(Boolean value) {

        threadLocalIsMeEndpointPatchRequest.set(value);
    }

    public static String getGlobalConsumerId() {
        return getTenantDomainFromContext();
    }

    public static String getUserConsumerId() {
        String userName = PrivilegedCarbonContext.getThreadLocalCarbonContext().getUsername();
        String currentTenantDomain = getTenantDomainFromContext();
        return UserCoreUtil.addTenantDomainToEntry(userName, currentTenantDomain);
    }

    /**
     * SCIM datetime format function.
     *
     * @param date
     * @return
     */
    public static String formatDateTime(Date date) {
        SimpleDateFormat sdf = new SimpleDateFormat(SCIMConstants.DATE_TIME_FORMAT);
        String formattedDate = sdf.format(date);
        return formattedDate;
    }

    /**
     * Converts claims in SCIM dialect to local WSO2 dialect.
     *
     * @param claimsMap         Map of SCIM claims and claim values.
     * @return                  map of Local WSO2 Claims and corresponding claim values.
     * @throws UserStoreException
     */
    public static Map<String, String> convertSCIMtoLocalDialect(Map<String, String> claimsMap)
            throws UserStoreException {

        return convertSCIMtoLocalDialect(claimsMap, new HashMap<>());
    }

    /**
     * Converts claims in SCIM dialect to local WSO2 dialect. When more than one SCIM claim is mapped to the same
     * local claim (a duplicate mapping, common in migrated environments), the value that differs from the currently
     * stored value is preferred, so an update is not silently discarded due to the iteration order of the claims map.
     *
     * @param claimsMap         Map of SCIM claims and claim values.
     * @param oldClaims         Currently stored claim values in local dialect, used to resolve duplicate mappings.
     *                          May be null or empty, in which case the last resolved value is kept.
     * @return                  map of Local WSO2 Claims and corresponding claim values.
     * @throws UserStoreException if the SCIM to local claim mappings cannot be retrieved.
     */
    public static Map<String, String> convertSCIMtoLocalDialect(Map<String, String> claimsMap,
                                                                Map<String, String> oldClaims)
            throws UserStoreException {

        Map<String, String> existingClaims = oldClaims == null ? Collections.emptyMap() : oldClaims;

        // Retrieve SCIM to Local Claim Mappings.
        Map<String, String> scimToLocalClaimMappings;
        Map<String, String> claimsInLocalDialect = new HashMap<>();
        scimToLocalClaimMappings = getSCIMtoLocalMappings();
        if (MapUtils.isNotEmpty(scimToLocalClaimMappings)) {
            for (Map.Entry entry : claimsMap.entrySet()) {
                String scimClaimUri = (String) entry.getKey();
                String localClaimUri = scimToLocalClaimMappings.get(scimClaimUri);
                if (StringUtils.isNotEmpty(localClaimUri)) {
                    if (!claimsInLocalDialect.containsKey(localClaimUri)) {
                        claimsInLocalDialect.put(localClaimUri, (String) entry.getValue());
                    } else {
                        String incomingClaimValue = (String) entry.getValue();
                        String storedClaimValue = existingClaims.get(localClaimUri);
                        if (!StringUtils.equals(incomingClaimValue, storedClaimValue)) {
                            claimsInLocalDialect.put(localClaimUri, incomingClaimValue);
                            if (log.isDebugEnabled()) {
                                log.debug("Multiple SCIM claims are mapped to the local claim: " + localClaimUri
                                        + ". Preferring the updated value received for the SCIM claim: "
                                        + scimClaimUri);
                            }
                        } else if (log.isDebugEnabled()) {
                            log.debug("Multiple SCIM claims are mapped to the local claim: " + localClaimUri
                                    + ". Retaining the already resolved value over the unchanged value received for "
                                    + "the SCIM claim: " + scimClaimUri);
                        }
                    }
                }
            }
        }

        return claimsInLocalDialect;
    }

    /**
     * Convert the passed time to the method into a microtimestamp.
     *
     * @param timestamp The timestamp to be converted.
     * @return The converted microtimestamp.
     */
    private static String convertToMicroTimestamp(String timestamp) {

        if (StringUtils.isBlank(timestamp)) {
            return timestamp;
        }

        Instant instant = Instant.parse(timestamp);
        return AttributeUtil.formatDateTime(instant.truncatedTo(ChronoUnit.MICROS));
    }

    /**
     * Converts claims in local WSO2 dialect to SCIM dialect.
     *
     * @param claimsMap         Map of local claims and claim values.
     * @return                  map of SCIM claims and corresponding claim values.
     * @throws UserStoreException
     */
    public static Map<String, String> convertLocalToSCIMDialect(Map<String, String> claimsMap, Map<String, String>
            scimToLocalClaimMappings) throws UserStoreException {

        if (MapUtils.isEmpty(scimToLocalClaimMappings)) {
            // Retrieve Local to SCIM Claim Mappings from db.
            scimToLocalClaimMappings = getSCIMtoLocalMappings();
        }

        Map<String, String> claimsInSCIMDialect = new HashMap<>();
        if (MapUtils.isNotEmpty(scimToLocalClaimMappings)) {
            for (Map.Entry entry : scimToLocalClaimMappings.entrySet()) {
                String claimValue = claimsMap.get(entry.getValue());
                if (StringUtils.isNotEmpty(claimValue)) {
                    String scimClaimUri = (String) entry.getKey();
                    if (SCIMConstants.CommonSchemaConstants.CREATED_URI.equals(scimClaimUri) ||
                            SCIMConstants.CommonSchemaConstants.LAST_MODIFIED_URI.equals(scimClaimUri)) {
                        claimValue = convertToMicroTimestamp(claimValue);
                    }
                    claimsInSCIMDialect.put(scimClaimUri, claimValue);
                }
            }
        }
        return claimsInSCIMDialect;
    }

    /**
     * Retrieves SCIM to Local Claim Mappings.
     *
     * @return Map of SCIM claims and corresponding Local WSO2 claims.
     * @throws UserStoreException
     */
    public static Map<String, String> getSCIMtoLocalMappings() throws UserStoreException {

        String tenantDomain = getTenantDomain();

        Map<String, String> scimToLocalClaimMap = new HashMap<>();
        try {
            // Get the SCIM "Core" claims.
            Map<String, String> coreClaims = ClaimMetadataHandler.getInstance()
                    .getMappingsMapFromOtherDialectToCarbon(SCIMCommonConstants.SCIM_CORE_CLAIM_DIALECT, null,
                            tenantDomain, false);
            scimToLocalClaimMap.putAll(coreClaims);

            // Get the SCIM "User" claims.
            Map<String, String> userClaims = ClaimMetadataHandler.getInstance()
                    .getMappingsMapFromOtherDialectToCarbon(SCIMCommonConstants.SCIM_USER_CLAIM_DIALECT, null,
                            tenantDomain, false);
            scimToLocalClaimMap.putAll(userClaims);

            // Get the extension claims, if there are any extensions enabled.
            if (SCIMUserSchemaExtensionBuilder.getInstance().getExtensionSchema() != null) {
                Map<String, String> enterpriseExtensionClaims = ClaimMetadataHandler.getInstance()
                        .getMappingsMapFromOtherDialectToCarbon(SCIMUserSchemaExtensionBuilder.getInstance()
                                .getExtensionSchema().getURI(), null, tenantDomain, false);
                scimToLocalClaimMap.putAll(enterpriseExtensionClaims);
            }
            if (SCIMSystemSchemaExtensionBuilder.getInstance().getExtensionSchema() != null) {
                Map<String, String> systemExtensionClaims = ClaimMetadataHandler.getInstance()
                        .getMappingsMapFromOtherDialectToCarbon(SCIMSystemSchemaExtensionBuilder.getInstance()
                                .getExtensionSchema().getURI(), null, tenantDomain, false);
                scimToLocalClaimMap.putAll(systemExtensionClaims);
            }
            // Add agent schema claims if agent schema extension is enabled and available.
            if (Boolean.TRUE.equals(getThreadLocalIsSCIMAgentFlow())) {
                Map<String, String> agentExtensionClaims = ClaimMetadataHandler.getInstance()
                        .getMappingsMapFromOtherDialectToCarbon(SCIMAgentSchemaExtensionBuilder.getInstance().getURI(),
                                null, tenantDomain, false);
                scimToLocalClaimMap.putAll(agentExtensionClaims);
            }

            String userTenantDomain = getTenantDomain();
            Map<String, String> customExtensionClaims =
                    ClaimMetadataHandler.getInstance().getMappingsMapFromOtherDialectToCarbon(getCustomSchemaURI(),
                            null, userTenantDomain, false);
            scimToLocalClaimMap.putAll(customExtensionClaims);

            return scimToLocalClaimMap;
        } catch (ClaimMetadataException e) {
            throw new UserStoreException("Error occurred while retrieving SCIM to Local claim mappings for tenant " +
                    "domain : " + tenantDomain, e);
        }
    }

    /**
     * This is used to get tenant domain.
     *
     * @return user's tenant domain.
     */
    private static String getTenantDomain() {

        String tenantDomain;
        if (IdentityTenantUtil.isTenantQualifiedUrlsEnabled()) {
            tenantDomain = getTenantDomainFromContext();
        } else {
            tenantDomain = PrivilegedCarbonContext.getThreadLocalCarbonContext().getTenantDomain();
        }

        if (StringUtils.isBlank(tenantDomain)){
            if (log.isDebugEnabled()) {
                log.debug("Tenant domain is empty, hence reading it as the super tenant domain.");
            }
            tenantDomain = MultitenantConstants.SUPER_TENANT_DOMAIN_NAME;
        }
        return tenantDomain;
    }

    /**
     * Checks whether the identity.xml config is available for applying filtering enhancements. This makes sure that Eq
     * should strictly check for the String match (in this case cross user store search should not be performed).
     * This config also enforces consistency on the filtered attribute formats in the response.
     *
     * @return whether 'EnableFilteringEnhancements' property is enabled in identity.xml.
     */
    public static boolean isFilteringEnhancementsEnabled() {

        return Boolean.parseBoolean(IdentityUtil.getProperty
                (SCIMCommonConstants.SCIM_ENABLE_FILTERING_ENHANCEMENTS));
    }

    /**
     * Checks whether the identity.xml config is available for applying filtering enhancements. If that property
     * enabled, then this will return true/false accordingly.
     *
     * @return whether 'FilterUsersAndGroupsOnlyFromPrimaryDomain' property is enabled in identity.xml.
     */
    public static boolean isFilterUsersAndGroupsOnlyFromPrimaryDomainEnabled() {

        return Boolean.parseBoolean(IdentityUtil
                .getProperty(SCIMCommonConstants.SCIM_ENABLE_FILTER_USERS_AND_GROUPS_ONLY_FROM_PRIMARY_DOMAIN));
    }

    /**
     * Checks whether the identity.xml config is available to consider max user limit for total results.If that property
     * enabled, then this will return true.
     *
     * @return whether 'ConsiderMaxLimitForTotalResult' property is enabled in identity.xml.
     */
    public static boolean isConsiderMaxLimitForTotalResultEnabled() {

        return Boolean.parseBoolean(IdentityUtil
                .getProperty(SCIMCommonConstants.SCIM_ENABLE_CONSIDER_MAX_LIMIT_FOR_TOTAL_RESULT));
    }

    /**
     * Checks whether the identity.xml config is available to consider total records matching the client
     * query for the 'totalResults' in LDAP. If that property enabled, then this will return true.
     *
     * @return whether 'ConsiderTotalRecordsForTotalResultLDAP' property is enabled in identity.xml.
     */
    public static boolean isConsiderTotalRecordsForTotalResultOfLDAPEnabled() {

        return Boolean.parseBoolean(IdentityUtil
                .getProperty(SCIMCommonConstants.SCIM_ENABLE_CONSIDER_TOTAL_RECORDS_FOR_TOTAL_RESULT_OF_LDAP));
    }

    /**
     * Checks whether the identity.xml config is available for prepending the 'PRIMARY/' in each role and
     * which belong to Primary domain in the response of Groups endpoints.
     *
     * @return whether 'MandateDomainForGroupNamesInGroupsResponse' property is enabled in identity.xml.
     */
    public static boolean mandateDomainForGroupNamesInGroupsResponse() {

        return Boolean.parseBoolean(IdentityUtil
                .getProperty(SCIMCommonConstants.SCIM_ENABLE_MANDATE_DOMAIN_FOR_GROUPNAMES_IN_GROUPS_RESPONSE));
    }

    /**
     * Checks whether the identity.xml config is available for prepending the 'PRIMARY/' in each role and
     * username which belong to Primary domain in the responses of both Users and Groups endpoints.
     *
     * @return whether 'MandateDomainForUsernamesAndGroupNamesInResponse' property is enabled in identity.xml.
     */
    public static boolean mandateDomainForUsernamesAndGroupNamesInResponse() {

        return Boolean.parseBoolean(IdentityUtil
                .getProperty(SCIMCommonConstants.SCIM_ENABLE_MANDATE_DOMAIN_FOR_USERNAMES_AND_GROUPNAMES_IN_RESPONSE));
    }

    /**
     * Method to prepend PRIMARY domain name to given String when that String not contains DOMAIN_SEPARATOR.
     * @param value
     * @return Given String if given String not contains DOMAIN_SEPARATOR, String with PRIMARY domain otherwise.
     */
    public static String prependDomain(String value) {

        if (StringUtils.contains(value, CarbonConstants.DOMAIN_SEPARATOR)) {
            return value;
        } else {
            return UserCoreConstants.PRIMARY_DEFAULT_DOMAIN_NAME + CarbonConstants.DOMAIN_SEPARATOR + value;
        }
    }

    /**
     * Method to extract domain name from the input value passed in to this method.
     *
     * @param nameWithDomain string which contains domain name
     * @return extracted domain value or empty string if no domain.
     */
    public static String extractDomain(String nameWithDomain) {

        if (nameWithDomain != null && nameWithDomain.indexOf(CarbonConstants.DOMAIN_SEPARATOR) > 0) {
            String domain = nameWithDomain.substring(0, nameWithDomain.indexOf(CarbonConstants.DOMAIN_SEPARATOR));
            return domain;
        } else {
            return null;
        }
    }

    /**
     * Checks whether the given role is an internal or application role.
     *
     * @param roleName Role name.
     * @return Whether the passed role is "internal" or "application".
     */
    public static boolean isHybridRole(String roleName) {

        return roleName.toLowerCase().startsWith((SCIMCommonConstants.INTERNAL_DOMAIN +
                CarbonConstants.DOMAIN_SEPARATOR).toLowerCase()) ||
                roleName.toLowerCase().startsWith((SCIMCommonConstants.APPLICATION_DOMAIN +
                        CarbonConstants.DOMAIN_SEPARATOR).toLowerCase());
    }

    /**
     * Check if SCIM enterprise user extension has been enabled.
     *
     * @return True if enterprise user extension enabled
     * @deprecated Use {@link #isUserExtensionEnabled()} instead.
     */
    @Deprecated
    public static boolean isEnterpriseUserExtensionEnabled() {

        return Boolean.parseBoolean(SCIMConfigProcessor.getInstance()
                .getProperty(SCIMCommonConstants.USER_SCHEMA_EXTENSION_ENABLED));
    }

    /**
     * Check if SCIM enterprise user extension has been enabled.
     *
     * @return True if enterprise user extension enabled
     */
    public static boolean isUserExtensionEnabled() {

        return Boolean.parseBoolean(SCIMConfigProcessor.getInstance()
                .getProperty(SCIMCommonConstants.USER_SCHEMA_EXTENSION_ENABLED));
    }

    /**
     * Checks whether the identity.xml config is available to enable group based user filtering improvements.
     *
     * @return Whether 'SCIM_ENABLE_GROUP_BASED_USER_FILTERING_IMPROVEMENTS' property is enabled in identity.xml.
     */
    public static boolean isGroupBasedUserFilteringImprovementsEnabled() {

        return Boolean.parseBoolean(IdentityUtil.getProperty(
                SCIMCommonConstants.SCIM_ENABLE_GROUP_BASED_USER_FILTERING_IMPROVEMENTS));
    }

    /**
     * Checks whether the identity.xml config is available to notify userstore availability.
     *
     * @return whether 'NotifyUserstoreStatus' property is enabled in the identity.xml.
     */
    public static boolean isNotifyUserstoreStatusEnabled() {

        return Boolean.parseBoolean(IdentityUtil.getProperty(SCIMCommonConstants.SCIM_NOTIFY_USERSTORE_STATUS));
    }

    public static Map<ExternalClaim, LocalClaim> getMappedLocalClaimsForDialect(String externalClaimDialect,
                                                                                String tenantDomain) throws
            CharonException {

        try {
            ClaimMetadataManagementService claimMetadataManagementService =
                    SCIMCommonComponentHolder.getClaimManagementService();
            List<ExternalClaim> externalClaimList =
                    claimMetadataManagementService.getExternalClaims(externalClaimDialect, tenantDomain);
            List<LocalClaim> localClaimList = claimMetadataManagementService.getLocalClaims(tenantDomain);
            Map<ExternalClaim, LocalClaim> externalClaimLocalClaimMap = new HashMap<>();
            if (externalClaimList != null && localClaimList != null) {
                externalClaimList.forEach(externalClaim ->
                        getMappedLocalClaim(externalClaim, localClaimList)
                                .ifPresent(mappedLocalClaim -> externalClaimLocalClaimMap.put(externalClaim,
                                        mappedLocalClaim)));
            }
            return externalClaimLocalClaimMap;
        } catch (ClaimMetadataException e) {
            throw new CharonException("Error while retrieving schema attribute details.", e);
        }
    }

    /**
     * Checks if the configuration in identity.xml enables appending the error code to the error detail.
     * By default, this feature is enabled.
     *
     * @return Returns true by default. If the configuration is present, its value is returned.
     */
    public static boolean isErrorCodeForPasswordPolicyViolationEnabled() {

        String configValue =
                IdentityUtil.getProperty(SCIMCommonConstants.ENABLE_ERROR_CODE_FOR_PASSWORD_POLICY_VIOLATION);

        if (configValue == null) {
            return true;
        }

        return Boolean.parseBoolean(configValue);
    }

    /**
     * Get mapped local claim for specified external claim.
     *
     * @param externalClaim
     * @param localClaimList
     * @return
     */
    private static Optional<LocalClaim> getMappedLocalClaim(ExternalClaim externalClaim,
                                                            List<LocalClaim> localClaimList) {

        if (localClaimList == null) {
            return Optional.empty();
        }
        return localClaimList.stream()
                .filter(localClaim -> localClaim.getClaimURI().equals(externalClaim.getMappedLocalClaim()))
                .findAny();
    }

    /**
     * Check if SCIM custom user schema has been enabled or not. By default, it is enabled.
     *
     * @return True if SCIM custom user schema is enabled.
     */
    public static boolean isCustomSchemaEnabled() {

        String isCustomSchemaEnabled =
                SCIMConfigProcessor.getInstance().getProperty(SCIMCommonConstants.CUSTOM_USER_SCHEMA_ENABLED);
        if (StringUtils.isNotBlank(isCustomSchemaEnabled)) {
            return Boolean.parseBoolean(isCustomSchemaEnabled);
        }
        return true;
    }

    /**
     * Return custom schema URI.
     *
     * @return custom schema URI.
     */
    public static String getCustomSchemaURI() {

        String customSchemaURI =
                SCIMConfigProcessor.getInstance().getProperty(SCIMCommonConstants.CUSTOM_USER_SCHEMA_URI);
        if (StringUtils.isNotBlank(customSchemaURI)) {
            return customSchemaURI;
        }
        return SCIMConstants.CUSTOM_EXTENSION_SCHEMA_URI;
    }

    public static boolean isExtensionSchemasListingEnabledInResourceTypesAPI() {

        String isExtensionSchemasListingEnabled =
                SCIMConfigProcessor.getInstance().getProperty(SCIMCommonConstants.LIST_USER_EXTENSION_SCHEMAS_ENABLED);
        if (StringUtils.isNotBlank(isExtensionSchemasListingEnabled)) {
            return Boolean.parseBoolean(isExtensionSchemasListingEnabled);
        }
        return true;
    }

    /**
     * Build the search value after appending the delimiters according to the attribute name to be filtered.
     *
     * @param attributeName   Filter attribute name.
     * @param filterOperation Operator value.
     * @param attributeValue  Search value.
     * @param delimiter       Filter delimiter based on search type.
     * @return Search attribute.
     */
    private String buildSearchAttributeValue(String attributeName, String filterOperation, String attributeValue,
                                                   String delimiter) {

        String searchAttribute = null;
        if (filterOperation.equalsIgnoreCase(SCIMCommonConstants.CO)) {
            searchAttribute = createSearchValueForCoOperation(attributeName, filterOperation, attributeValue,
                    delimiter);
        } else if (filterOperation.equalsIgnoreCase(SCIMCommonConstants.SW)) {
            searchAttribute = attributeValue + delimiter;
        } else if (filterOperation.equalsIgnoreCase(SCIMCommonConstants.EW)) {
            searchAttribute = createSearchValueForEwOperation(attributeName, filterOperation, attributeValue,
                    delimiter);
        } else if (filterOperation.equalsIgnoreCase(SCIMCommonConstants.EQ)) {
            searchAttribute = attributeValue;
        }
        return searchAttribute;
    }

    /**
     * Create search value for CO operation.
     *
     * @param attributeName   Filter attribute name.
     * @param filterOperation Operator value.
     * @param attributeValue  Filter attribute value.
     * @param delimiter       Filter delimiter based on search type.
     * @return Search attribute value.
     */
    private String createSearchValueForCoOperation(String attributeName, String filterOperation,
                                                          String attributeValue, String delimiter) {

        /*
         * For attributes which support domain embedding, create search value by appending the delimiter after the
         * domain separator.
         */
        if (isDomainSupportedAttribute(attributeName)) {

            // Check whether domain is embedded in the attribute value.
            String[] attributeItems = attributeValue.split(CarbonConstants.DOMAIN_SEPARATOR, 2);
            if (attributeItems.length > 1) {
                return createSearchValueWithDomainForCoEwOperations(attributeName, filterOperation, attributeValue,
                        delimiter, attributeItems);
            } else {
                return delimiter + attributeValue + delimiter;
            }
        } else {
            return delimiter + attributeValue + delimiter;
        }
    }

    /**
     * Check whether the filter attribute support filtering with the domain embedded in the attribute value.
     *
     * @param attributeName Attribute to filter.
     * @return True if the given attribute support embedding domain in attribute value.
     */
    private boolean isDomainSupportedAttribute(String attributeName) {

        return SCIMConstants.UserSchemaConstants.USER_NAME_URI.equalsIgnoreCase(attributeName)
                || SCIMConstants.CommonSchemaConstants.ID_URI.equalsIgnoreCase(attributeName)
                || SCIMConstants.UserSchemaConstants.GROUP_URI.equalsIgnoreCase(attributeName)
                || SCIMConstants.GroupSchemaConstants.DISPLAY_NAME_URI.equalsIgnoreCase(attributeName)
                || SCIMConstants.GroupSchemaConstants.DISPLAY_URI.equalsIgnoreCase(attributeName);
    }

    /**
     * Create search value for CO and EW operations when domain is detected in the filter attribute value.
     *
     * @param attributeName   Filter attribute name.
     * @param filterOperation Operator value.
     * @param attributeValue  Search value.
     * @param delimiter       Filter delimiter based on search type.
     * @param attributeItems  Extracted domain and filter value.
     * @return Search attribute value.
     */
    private String createSearchValueWithDomainForCoEwOperations(String attributeName, String filterOperation,
                                                                       String attributeValue, String delimiter,
                                                                       String[] attributeItems) {

        String searchAttribute;
        if (log.isDebugEnabled()) {
            log.debug(String.format("Domain detected in attribute value: %s for filter attribute: %s for filter " +
                    "operation: %s.", attributeValue, attributeName, filterOperation));
        }
        if (filterOperation.equalsIgnoreCase(SCIMCommonConstants.EW)) {
            searchAttribute = attributeItems[0] + CarbonConstants.DOMAIN_SEPARATOR + delimiter + attributeItems[1];
        } else if (filterOperation.equalsIgnoreCase(SCIMCommonConstants.CO)) {
            searchAttribute =
                    attributeItems[0] + CarbonConstants.DOMAIN_SEPARATOR + delimiter + attributeItems[1] + delimiter;
        } else {
            if (log.isDebugEnabled()) {
                log.debug(String.format("Filter operation: %s is not supported by method "
                        + "createSearchValueWithDomainForCoEwOperations to create a search value", filterOperation));
            }
            searchAttribute = attributeValue;
        }
        if (log.isDebugEnabled()) {
            log.debug(String.format("Search attribute value: %s is created for operation: %s created with domain : %s ",
                    searchAttribute, filterOperation, attributeItems[0]));
        }
        return searchAttribute;
    }

    /**
     * Create search value for EW operation.
     *
     * @param attributeName   Filter attribute name.
     * @param filterOperation Operator value.
     * @param attributeValue  Filter attribute value.
     * @param delimiter       Filter delimiter based on search type.
     * @return Search attribute value.
     */
    private String createSearchValueForEwOperation(String attributeName, String filterOperation, String attributeValue,
                                                          String delimiter) {

        /*
         *For attributes which support domain embedding, create search value by appending the delimiter after
         * the domain separator.
         */
        if (isDomainSupportedAttribute(attributeName)) {
            // Extract the domain attached to the attribute value and then append the delimiter.
            String[] attributeItems = attributeValue.split(CarbonConstants.DOMAIN_SEPARATOR, 2);
            if (attributeItems.length > 1) {
                return createSearchValueWithDomainForCoEwOperations(attributeName, filterOperation, attributeValue,
                        delimiter, attributeItems);
            } else {
                return delimiter + attributeValue;
            }
        } else {
            return delimiter + attributeValue;
        }
    }

    /**
     * Checks whether the regex validation for user claim input is enabled.
     *
     * @return True if regex validation for user claims enabled.
     */
    public static boolean isRegexValidationForUserClaimEnabled() {

        return Boolean.parseBoolean(IdentityUtil
                .getProperty(SCIMCommonConstants.ENABLE_REGEX_VALIDATION_FOR_USER_CLAIM_INPUTS));
    }

    /**
     * Returns SCIM2 custom AttributeSchema of the tenant.
     *
     * @param tenantId  Tenant ID.
     * @return scim2 custom schema.
     * @throws CharonException If an error occurred in retrieving custom schema.
     */
    public static AttributeSchema buildCustomSchema(int tenantId) throws CharonException {

        if (!SCIMCommonUtils.isCustomSchemaEnabled()) {
            return null;
        }
        try {
            SCIMCustomSchemaProcessor scimCustomSchemaProcessor = new SCIMCustomSchemaProcessor();
            List<SCIMCustomAttribute> attributes =
                    scimCustomSchemaProcessor.getCustomAttributes(IdentityTenantUtil.getTenantDomain(tenantId),
                            getCustomSchemaURI());
            AttributeSchema attributeSchema = SCIMCustomSchemaExtensionBuilder.getInstance()
                    .buildUserCustomSchemaExtension(attributes);
            SCIMCustomAttributeSchemaCache.getInstance().addSCIMCustomAttributeSchemaOnRead(tenantId, attributeSchema);
            return attributeSchema;
        } catch (InternalErrorException | IdentitySCIMException e) {
            throw new CharonException("Error while building scim custom schema", e);
        }
    }

    /**
     * Returns SCIM2 system AttributeSchema of the tenant.
     *
     * @param tenantId  Tenant ID.
     * @return scim2 system schema.
     * @throws CharonException If an error occurred in retrieving custom schema.
     */
    public static AttributeSchema buildSystemSchema(int tenantId) throws CharonException {

        try {
            SCIMCustomSchemaProcessor scimCustomSchemaProcessor = new SCIMCustomSchemaProcessor();
            List<SCIMCustomAttribute> attributes =
                    scimCustomSchemaProcessor.getCustomAttributes(IdentityTenantUtil.getTenantDomain(tenantId),
                            SCIMConstants.SYSTEM_USER_SCHEMA_URI);
            AttributeSchema attributeSchema = SCIMSystemSchemaExtensionBuilder.getInstance()
                    .buildSystemSchemaExtension(attributes);
            SCIMSystemAttributeSchemaCache.getInstance().addSCIMSystemAttributeSchemaOnRead(tenantId, attributeSchema);
            return attributeSchema;
        } catch (InternalErrorException | IdentitySCIMException e) {
            throw new CharonException("Error while building scim system schema", e);
        }
    }

    /**
     * Returns SCIM2 agent AttributeSchema of the tenant.
     *
     * @param tenantId
     * @throws CharonException
     */
    public static AttributeSchema buildAgentSchema(int tenantId) throws CharonException {

        try {
            SCIMCustomSchemaProcessor scimCustomSchemaProcessor = new SCIMCustomSchemaProcessor();
            List<SCIMCustomAttribute> attributes = scimCustomSchemaProcessor.getCustomAttributes(
                    IdentityTenantUtil.getTenantDomain(tenantId),
                    SCIMConstants.AGENT_SCHEMA_URI);
            AttributeSchema attributeSchema = SCIMAgentSchemaExtensionBuilder.getInstance()
                    .buildAgentSchemaExtension(attributes);
            SCIMAgentAttributeSchemaCache.getInstance().addSCIMAgentAttributeSchemaOnRead(tenantId, attributeSchema);
            return attributeSchema;
        } catch (InternalErrorException | IdentitySCIMException e) {
            log.error("Error while building SCIM agent schema", e);
        }
        return null;
    }

    public static void updateEveryOneRoleV2MetaData(int tenantId) {

        // Handle everyone role creation also here if legacy runtime is disabled.
        if (!CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME) {
            try {
                UserStoreManager userStoreManager = (UserStoreManager) SCIMCommonComponentHolder.getRealmService().
                        getTenantUserRealm(tenantId).getUserStoreManager();
                SCIMGroupHandler scimGroupHandler = new SCIMGroupHandler(userStoreManager.getTenantId());
                String everyoneRoleName = userStoreManager.getRealmConfiguration().getEveryOneRoleName();
                if (!scimGroupHandler.isGroupExisting(everyoneRoleName)) {
                    scimGroupHandler.addRoleV2MandatoryAttributes(everyoneRoleName);
                }
            } catch (org.wso2.carbon.user.api.UserStoreException | IdentitySCIMException e) {
                log.error(e);
            }
        }
    }

    /**
     * Update system role meta data.
     *
     * @param tenantId Tenant Id.
     */
    public static void updateSystemRoleV2MetaData(int tenantId) {

        // Handle system role creation also here if legacy runtime is disabled.
        if (!CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME) {
            try {
                UserStoreManager userStoreManager = (UserStoreManager) SCIMCommonComponentHolder.getRealmService().
                        getTenantUserRealm(tenantId).getUserStoreManager();
                SCIMGroupHandler scimGroupHandler = new SCIMGroupHandler(userStoreManager.getTenantId());
                if (!scimGroupHandler.isGroupExisting(AccountConstants.ACCOUNT_LOCK_BYPASS_ROLE)) {
                    scimGroupHandler.addRoleV2MandatoryAttributes(AccountConstants.ACCOUNT_LOCK_BYPASS_ROLE);
                }
            } catch (org.wso2.carbon.user.api.UserStoreException | IdentitySCIMException e) {
                log.error(e);
            }
        }
    }

    /**
     * Get the request initiating (logged in) user ID.
     *
     * @return logged in user ID.
     */
    public static String getLoggedInUserID() throws CharonException {

        if (PrivilegedCarbonContext.getThreadLocalCarbonContext().getUserId() != null) {
            return PrivilegedCarbonContext.getThreadLocalCarbonContext().getUserId();
        }
        try {
            String loggedInUserName = PrivilegedCarbonContext.getThreadLocalCarbonContext().getUsername();
            String loggedInUserTenantDomain = PrivilegedCarbonContext.getThreadLocalCarbonContext().getTenantDomain();
            UserIDResolver userIDResolver = new UserIDResolver();
            return userIDResolver.getIDByName(loggedInUserName, loggedInUserTenantDomain);
        } catch (IdentityRoleManagementException e) {
            throw new CharonException("Error occurred while retrieving super admin ID.", e);
        }
    }

    /**
     * Check whether the given tenant domain is an organization.
     *
     * @param tenantDomain Tenant domain of the request.
     * @return True if the tenant domain is an organization.
     * @throws CharonException If an error occurred while checking the organization state.
     */
    public static boolean isOrganization(String tenantDomain) throws CharonException {

        try {
            return OrganizationManagementUtil.isOrganization(tenantDomain);
        } catch (OrganizationManagementException e) {
            throw new CharonException("Error occurred while checking the organization state.", e);
        }
    }

    /**
     * Validate the count query parameter.
     *
     * @param count Requested item count.
     * @return Validated count parameter.
     */
    public static int validateCountParameter(Integer count) {

        int maximumItemsPerPage = IdentityUtil.getMaximumItemPerPage();
        if (count > maximumItemsPerPage) {
            if (log.isDebugEnabled()) {
                log.debug(String.format("Given limit exceeds the maximum limit. Therefore the limit is set to %s.",
                        maximumItemsPerPage));
            }
            return maximumItemsPerPage;
        }

        return count;
    }

    /**
     * Read the SCIM User Endpoint Consider Server Wide config and returns it.
     *
     * @return If SCIM User Endpoint Consider Server Wise Config is enabled.
     */
    public static boolean isConsiderServerWideUserEndpointMaxLimitEnabled() {

        String considerServerWideUserEndpointMaxLimitProperty =
                IdentityUtil.getProperty(SCIMCommonConstants.CONSIDER_SERVER_WIDE_MAX_LIMIT_ENABLED);

        if (StringUtils.isBlank(considerServerWideUserEndpointMaxLimitProperty)) {
            return true;
        }
        return Boolean.parseBoolean(considerServerWideUserEndpointMaxLimitProperty);
    }

    public static boolean isExecutableUserProfileUpdate(Map<String, String> userClaimsToBeModified,
                                                        Map<String, String> userClaimsToBeDeleted) throws UserStoreException {

        if (!MapUtils.isEmpty(userClaimsToBeModified) || !MapUtils.isEmpty(userClaimsToBeDeleted)) {

            return hasAnyNonFlowInitiatorClaims(userClaimsToBeDeleted.keySet()) ||
                    hasAnyNonFlowInitiatorClaims(userClaimsToBeModified.keySet());
        }

        return false;
    }

    private static boolean hasAnyNonFlowInitiatorClaims(Set<String> claimUriList) throws UserStoreException {

        for (String claimUri : claimUriList) {

            if (!isFlowInitiatorClaim(claimUri)) {
                return true;
            }
        }
        return false;
    }

    public static boolean isFlowInitiatorClaim(String claimUri) throws UserStoreException {

        ClaimMetadataManagementService claimMetadataManagementService = SCIMCommonComponentHolder
                .getClaimManagementService();
        String tenantDomain = IdentityContext.getThreadLocalIdentityContext().getTenantDomain();

        try {
            Optional<LocalClaim> localClaim = claimMetadataManagementService.getLocalClaim(claimUri, tenantDomain);
            return localClaim.isPresent() && localClaim.get().getFlowInitiator();
        } catch (ClaimMetadataException e) {
            throw new UserStoreException(String.format("Error while reading claim meta data of %s", claimUri), e);
        }
    }

    public static boolean isExecutableUserProfileUpdate(Map<String, String> userClaimsExcludingMultiValuedClaimsToBeModified,
                                                        Map<String, String> userClaimsExcludingMultiValuedClaimsToBeDeleted,
                                                        Map<String, List<String>> simpleMultiValuedClaimsToBeAdded,
                                                        Map<String, List<String>> simpleMultiValuedClaimsToBeRemoved)
            throws UserStoreException {

        if (!MapUtils.isEmpty(userClaimsExcludingMultiValuedClaimsToBeModified) ||
                !MapUtils.isEmpty(userClaimsExcludingMultiValuedClaimsToBeDeleted) ||
                !MapUtils.isEmpty(simpleMultiValuedClaimsToBeAdded) ||
                !MapUtils.isEmpty(simpleMultiValuedClaimsToBeRemoved)) {

            return hasAnyNonFlowInitiatorClaims(userClaimsExcludingMultiValuedClaimsToBeModified.keySet()) ||
                    hasAnyNonFlowInitiatorClaims(userClaimsExcludingMultiValuedClaimsToBeDeleted.keySet()) ||
                    hasAnyNonFlowInitiatorClaims(simpleMultiValuedClaimsToBeAdded.keySet()) ||
                    hasAnyNonFlowInitiatorClaims(simpleMultiValuedClaimsToBeRemoved.keySet());
        }

        return false;
    }

    /**
     * Populate the multi-valued claims to be modified by adding the values to be added and
     * removing the values to be removed from the existing claim values of a particular multi-valued claim of a user.
     *
     * @param existingClaimsOfUser      Existing claims of the user.
     * @param multiValuedClaimsToAdd    Multi-valued claims to be added.
     * @param multiValuedClaimsToDelete Multi-valued claims to be deleted.
     * @return Multi-valued claims to be modified.
     */
    public static Map<String, String> getSimpleMultiValuedClaimsToModify(
            Map<String, String> existingClaimsOfUser,
            Map<String, List<String>> multiValuedClaimsToAdd,
            Map<String, List<String>> multiValuedClaimsToDelete) {

        String multiAttributeSeparator = FrameworkUtils.getMultiAttributeSeparator();
        Map<String, String> multiValuedClaimsToModify = new HashMap<>();

        Map<String, List<String>> existingClaimsAsList = existingClaimsOfUser.entrySet().stream()
                .collect(Collectors.toMap(
                        Map.Entry::getKey,
                        entry -> new ArrayList<>(
                                Arrays.asList(entry.getValue().split(Pattern.quote(multiAttributeSeparator))))));

        Function<String, List<String>> getMutableClaimList = claimURI -> {
            if (multiValuedClaimsToModify.containsKey(claimURI)) {
                return new ArrayList<>(Arrays.asList(
                        multiValuedClaimsToModify.get(claimURI).split(Pattern.quote(multiAttributeSeparator))));
            }
            return new ArrayList<>(existingClaimsAsList.getOrDefault(claimURI, new ArrayList<>()));
        };

        // Add the values to be added to the existing values of each multi-valued claim and
        // construct the new claim value joining the values
        if (multiValuedClaimsToAdd != null) {
            multiValuedClaimsToAdd.forEach((claimURI, valuesToAdd) -> {
                List<String> currentValues = getMutableClaimList.apply(claimURI);
                currentValues.addAll(valuesToAdd);
                multiValuedClaimsToModify.put(claimURI, String.join(multiAttributeSeparator, currentValues));
            });
        }

        // Remove the values to be removed from the existing values of each multi-valued claims
        // and construct the new claim value joining the values
        if (multiValuedClaimsToDelete != null) {
            multiValuedClaimsToDelete.forEach((claimURI, valuesToDelete) -> {
                List<String> currentValues = getMutableClaimList.apply(claimURI);
                if (!currentValues.isEmpty()) {
                    currentValues.removeAll(valuesToDelete);
                    multiValuedClaimsToModify.put(claimURI, String.join(multiAttributeSeparator, currentValues));
                }
            });
        }

        return multiValuedClaimsToModify;
    }

    /**
     * Checks whether SCIM2 Users endpoints should return a 409 Conflict response instead of a 400 Bad Request when
     * duplicate claims (uniqueness violations) are encountered. This setting is retrieved from the tenant-level
     * configuration store first. If it is not defined there, the method falls back to the server-level default
     * configuration.
     *
     * @return true if 409 Conflict responses should be returned for duplicate claims,
     *         false if 400 Bad Request responses should be used instead.
     */
    public static boolean isReturnConflictOnClaimUniquenessViolationEnabled() {

        String returnConflictOnClaimUniquenessViolationEnabled = null;

        try {
            // Get the configuration from the config store.
            Resource resource = SCIMCommonComponentHolder.getConfigurationManager()
                    .getResource(SCIMCommonConstants.RESOURCE_TYPE_COMPATIBILITY_SETTINGS,
                            SCIMCommonConstants.RESOURCE_NAME_SCIM2, true);

            if (resource != null && resource.getAttributes() != null) {
                returnConflictOnClaimUniquenessViolationEnabled = resource.getAttributes().stream()
                        .filter(attribute ->
                                SCIMCommonConstants.ATTRIBUTE_NAME_RETURN_CONFLICT_ON_CLAIM_UNIQUENESS_VIOLATION
                                .equals(attribute.getKey()))
                        .map(Attribute::getValue)
                        .findFirst()
                        .orElse(null);
            }
        } catch (ConfigurationManagementException e) {
            if (log.isDebugEnabled()) {
                log.debug("Error while retrieving configuration from config store for SCIM2 conflict on claim " +
                        "uniqueness violation. Falling back to server level config.", e);
            }
        }

        // Fallback to server level config if not found in config store.
        if (StringUtils.isBlank(returnConflictOnClaimUniquenessViolationEnabled)) {
            returnConflictOnClaimUniquenessViolationEnabled =
                    IdentityUtil.getProperty(SCIMCommonConstants.SCIM2_RETURN_CONFLICT_ON_CLAIM_UNIQUENESS_VIOLATION);
        }

        return Boolean.parseBoolean(returnConflictOnClaimUniquenessViolationEnabled);
    }

    /**
     * Gets the list of organizations for which the cache needs to be invalidated.
     * For v0 organizations, this is only the current organization. For v1
     * organizations, this is the current org and its sub-organizations.
     *
     * @param tenantId The id of the tenant for which the cache clearing was initiated.
     * @return List of organizations whose caches needs to be cleared based on the specified tenant ID.
     */
    public static List<Integer> getOrganizationsToInvalidateCaches(int tenantId) {

        List<Integer> tenantIdsToBeInvalidated = new ArrayList<>();
        tenantIdsToBeInvalidated.add(tenantId);
        String tenantDomain = IdentityTenantUtil.getTenantDomain(tenantId);
        try {
            if (Utils.isClaimAndOIDCScopeInheritanceEnabled(tenantDomain)) {
                String organizationId = SCIMCommonComponentHolder.getOrganizationManager()
                        .resolveOrganizationId(tenantDomain);
                List<BasicOrganization> childOrganizations = SCIMCommonComponentHolder
                        .getOrganizationManager()
                        .getChildOrganizations(organizationId, true);
                for (BasicOrganization childOrg : childOrganizations) {
                    int childTenantId = SCIMCommonComponentHolder.getRealmService().
                            getTenantManager().getTenantId(childOrg.getOrganizationHandle());
                    tenantIdsToBeInvalidated.add(childTenantId);
                }
            }
        } catch (OrganizationManagementException | org.wso2.carbon.user.api.UserStoreException e) {
            log.error("Error occurred while obtaining the child organizations for tenant id: " + tenantId, e);
        }
        return tenantIdsToBeInvalidated;
    }

    /**
     * Checks whether the identity.xml config is available to enable the spec compliant email handling. If that property
     * enabled, then this will return true.
     *
     * @return whether 'EnableSpecCompliantEmailHandling' property is enabled in identity.xml.
     */
    public static boolean isSpecCompliantEmailHandlingEnabled() {

        return Boolean.parseBoolean(IdentityUtil
                .getProperty(SCIMCommonConstants.SCIM2_ENABLE_SPEC_COMPLIANT_EMAIL_HANDLING));
    }

    /**
     * Returns the combined list of local claim URIs that are blocked from being updated via the
     * /scim2/Me endpoint. This merges both the base blocked claims.
     * ({@code SCIM2.Me.BlockedClaims}) and the extended blocked claims
     * ({@code SCIM2.Me.ExtendedBlockedClaims}) configured in identity.xml.
     *
     * @return Set of blocked local claim URIs for Me endpoint.
     */
    public static LinkedHashSet<String> getBlockedLocalClaimsForMeEndpoint() {

        LinkedHashSet<String> blockedClaims =
                new LinkedHashSet<>(IdentityUtil.getPropertyAsList(ME_ENDPOINT_NOT_UPDATABLE_CLAIMS));
        blockedClaims.addAll(IdentityUtil.getPropertyAsList(ME_ENDPOINT_EXTENDED_NOT_UPDATABLE_CLAIMS));
        return blockedClaims;
    }

    /**
     * Get the local claim URIs from the provided set that are blocked from being updated via the /scim2/Me endpoint.
     *
     * @param localClaimUris Set of local claim URIs to check.
     * @return Sorted list of the local claim URIs that are blocked for the /scim2/Me endpoint.
     */
    public static List<String> getBlockedClaimsForMeEndpoint(Set<String> localClaimUris) {

        if (localClaimUris == null || localClaimUris.isEmpty()) {
            return Collections.emptyList();
        }

        LinkedHashSet<String> blockedClaims = getBlockedLocalClaimsForMeEndpoint();
        if (blockedClaims.isEmpty()) {
            return Collections.emptyList();
        }
        Set<String> blockedClaimsLower = blockedClaims.stream()
                .map(String::toLowerCase)
                .collect(Collectors.toSet());
        return localClaimUris.stream()
                .filter(uri -> blockedClaimsLower.contains(uri.toLowerCase()))
                .sorted()
                .collect(Collectors.toList());
    }

    /**
     * Validates that none of the provided local claim URIs are restricted from being updated via
     * the /scim2/Me endpoint. The blocked claim lists are sourced from identity.xml via
     * {@link #getBlockedLocalClaimsForMeEndpoint()}.
     *
     * @param localClaimUris Set of local claim URIs that are about to be updated.
     * @throws BadRequestException If one or more of the provided claims are blocked.
     */
    public static void validateBlockedClaimsForMeEndpoint(Set<String> localClaimUris) throws BadRequestException {

        List<String> restrictedClaimsFound = getBlockedClaimsForMeEndpoint(localClaimUris);
        if (!restrictedClaimsFound.isEmpty()) {
            throw new BadRequestException(
                    "The following claims are not allowed to be updated via the scim2/Me endpoint: "
                            + String.join(", ", restrictedClaimsFound),
                    ResponseCodeConstants.MUTABILITY);
        }
    }

    /**
     * Validates that none of the provided local claim URIs are marked as read-only for the given attribute profile.
     *
     * @param localClaimUris Set of local claim URIs that are about to be updated.
     * @param profileName    Attribute profile name (e.g., "console", "endUser").
     * @param tenantDomain   Tenant domain.
     * @throws BadRequestException If one or more of the provided claims are read-only for the attribute profile.
     * @throws CharonException     If an error occurs while retrieving the local claims.
     */
    public static void validateReadOnlyClaimsForAttributeProfile(Set<String> localClaimUris, String profileName,
                                                                 String tenantDomain)
            throws BadRequestException, CharonException {

        List<String> readOnlyClaimsFound = getReadOnlyClaimsForAttributeProfile(localClaimUris, profileName,
                tenantDomain);
        if (!readOnlyClaimsFound.isEmpty()) {
            throw new BadRequestException(
                    "The following claims are read-only and cannot be updated: "
                            + String.join(", ", readOnlyClaimsFound),
                    ResponseCodeConstants.MUTABILITY);
        }
    }

    /**
     * Get the local claim URIs from the provided set that are marked as read-only for the given attribute profile.
     *
     * @param localClaimUris Set of local claim URIs to check.
     * @param profileName    Attribute profile name (e.g., "console", "endUser").
     * @param tenantDomain   Tenant domain.
     * @return Sorted list of the local claim URIs that are read-only for the attribute profile.
     * @throws CharonException If an error occurs while retrieving the local claims.
     */
    public static List<String> getReadOnlyClaimsForAttributeProfile(Set<String> localClaimUris, String profileName,
                                                                    String tenantDomain) throws CharonException {

        if (localClaimUris == null || localClaimUris.isEmpty()) {
            return Collections.emptyList();
        }

        List<LocalClaim> tenantLocalClaims;
        try {
            tenantLocalClaims = SCIMCommonComponentHolder.getClaimManagementService().getLocalClaims(tenantDomain);
        } catch (ClaimMetadataException e) {
            throw new CharonException("Error while retrieving local claims of tenant: " + tenantDomain, e);
        }
        String readOnlyProfilePropertyKey = ClaimConstants.PROFILES_CLAIM_PROPERTY_PREFIX + profileName +
                ClaimConstants.CLAIM_PROFILE_PROPERTY_DELIMITER + ClaimConstants.READ_ONLY_PROPERTY;
        return tenantLocalClaims.stream()
                .filter(localClaim -> localClaimUris.contains(localClaim.getClaimURI()))
                .filter(localClaim -> isReadOnlyForAttributeProfile(localClaim, readOnlyProfilePropertyKey))
                .map(LocalClaim::getClaimURI)
                .sorted()
                .collect(Collectors.toList());
    }

    /**
     * Checks whether the local claim is read-only for the attribute profile. A profile without its own read-only
     * value inherits the global read-only value of the claim.
     *
     * @param localClaim                 Local claim.
     * @param readOnlyProfilePropertyKey Read-only property key of the attribute profile.
     * @return True if the claim is read-only for the attribute profile.
     */
    private static boolean isReadOnlyForAttributeProfile(LocalClaim localClaim, String readOnlyProfilePropertyKey) {

        String profileReadOnlyValue = localClaim.getClaimProperty(readOnlyProfilePropertyKey);
        if (StringUtils.isNotBlank(profileReadOnlyValue)) {
            return Boolean.parseBoolean(profileReadOnlyValue);
        }
        return Boolean.parseBoolean(localClaim.getClaimProperty(ClaimConstants.READ_ONLY_PROPERTY));
    }
}
