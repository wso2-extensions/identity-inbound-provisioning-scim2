/*
 * Copyright (c) 2017-2026, WSO2 LLC. (http://www.wso2.com).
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

package org.wso2.carbon.identity.scim2.common.impl;

import java.util.Objects;
import org.apache.commons.collections.CollectionUtils;
import org.apache.commons.collections.ListUtils;
import org.apache.commons.collections.MapUtils;
import org.apache.commons.lang.ArrayUtils;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.lang.exception.ExceptionUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.apache.http.HttpStatus;
import org.json.JSONArray;
import org.json.JSONObject;
import org.wso2.carbon.CarbonConstants;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.application.authentication.framework.util.FrameworkUtils;
import org.wso2.carbon.identity.application.common.IdentityApplicationManagementException;
import org.wso2.carbon.identity.application.common.model.ServiceProvider;
import org.wso2.carbon.identity.application.mgt.ApplicationManagementService;
import org.wso2.carbon.identity.central.log.mgt.utils.LoggerUtils;
import org.wso2.carbon.identity.claim.metadata.mgt.ClaimMetadataManagementService;
import org.wso2.carbon.identity.claim.metadata.mgt.exception.ClaimMetadataException;
import org.wso2.carbon.identity.claim.metadata.mgt.model.ExternalClaim;
import org.wso2.carbon.identity.claim.metadata.mgt.model.LocalClaim;
import org.wso2.carbon.identity.claim.metadata.mgt.util.ClaimConstants;
import org.wso2.carbon.identity.compatibility.settings.core.CompatibilitySettingsManagerImpl;
import org.wso2.carbon.identity.compatibility.settings.core.exception.CompatibilitySettingException;
import org.wso2.carbon.identity.compatibility.settings.core.model.CompatibilitySetting;
import org.wso2.carbon.identity.compatibility.settings.core.model.CompatibilitySettingGroup;
import org.wso2.carbon.identity.compatibility.settings.core.service.CompatibilitySettingsService;
import org.wso2.carbon.identity.configuration.mgt.core.exception.ConfigurationManagementException;
import org.wso2.carbon.identity.configuration.mgt.core.model.Resource;
import org.wso2.carbon.identity.core.context.IdentityContext;
import org.wso2.carbon.identity.core.context.model.Flow;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.event.IdentityEventConstants;
import org.wso2.carbon.identity.event.IdentityEventException;
import org.wso2.carbon.identity.event.event.Event;
import org.wso2.carbon.identity.mgt.policy.PolicyViolationException;
import org.wso2.carbon.identity.organization.management.organization.user.sharing.OrganizationUserSharingService;
import org.wso2.carbon.identity.organization.management.organization.user.sharing.models.UserAssociation;
import org.wso2.carbon.identity.organization.management.service.OrganizationManager;
import org.wso2.carbon.identity.organization.management.service.exception.OrganizationManagementException;
import org.wso2.carbon.identity.organization.management.service.util.OrganizationManagementUtil;
import org.wso2.carbon.identity.provisioning.IdentityProvisioningConstants;
import org.wso2.carbon.identity.recovery.IdentityRecoveryConstants;

import static org.wso2.carbon.identity.core.util.IdentityCoreConstants.SINGLE_CHARACTER_WILDCARD;
import static org.wso2.carbon.identity.recovery.util.Utils.getConnectorConfig;
import org.wso2.carbon.identity.role.v2.mgt.core.RoleManagementService;
import org.wso2.carbon.identity.role.v2.mgt.core.exception.IdentityRoleManagementClientException;
import org.wso2.carbon.identity.role.v2.mgt.core.exception.IdentityRoleManagementException;
import org.wso2.carbon.identity.role.v2.mgt.core.model.RoleBasicInfo;
import org.wso2.carbon.identity.role.v2.mgt.core.model.UserBasicInfo;
import org.wso2.carbon.identity.scim2.common.DAO.GroupDAO;
import org.wso2.carbon.identity.scim2.common.cache.SCIMAgentAttributeSchemaCache;
import org.wso2.carbon.identity.scim2.common.cache.SCIMCustomAttributeSchemaCache;
import org.wso2.carbon.identity.scim2.common.cache.SCIMSystemAttributeSchemaCache;
import org.wso2.carbon.identity.scim2.common.exceptions.IdentitySCIMException;
import org.wso2.carbon.identity.scim2.common.extenstion.SCIMUserStoreErrorResolver;
import org.wso2.carbon.identity.scim2.common.extenstion.SCIMUserStoreException;
import org.wso2.carbon.identity.scim2.common.group.SCIMGroupHandler;
import org.wso2.carbon.identity.scim2.common.internal.action.PreUpdateProfileActionExecutor;
import org.wso2.carbon.identity.scim2.common.internal.component.SCIMCommonComponentHolder;
import org.wso2.carbon.identity.scim2.common.utils.AttributeMapper;
import org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants;
import org.wso2.carbon.identity.scim2.common.utils.SCIMCommonUtils;
import org.wso2.carbon.identity.unique.claim.mgt.constants.UniqueClaimConstants;
import org.wso2.carbon.identity.user.action.api.constant.UserActionError;
import org.wso2.carbon.identity.user.action.api.exception.UserActionExecutionClientException;
import org.wso2.carbon.identity.workflow.mgt.exception.WorkflowException;
import org.wso2.carbon.user.api.ClaimMapping;
import org.wso2.carbon.user.api.UserStoreException;
import org.wso2.carbon.user.core.PaginatedUserStoreManager;
import org.wso2.carbon.user.core.UserCoreConstants;
import org.wso2.carbon.user.core.UserStoreClientException;
import org.wso2.carbon.user.core.UserStoreManager;
import org.wso2.carbon.user.core.claim.ClaimManager;
import org.wso2.carbon.user.core.common.AbstractUserStoreManager;
import org.wso2.carbon.user.core.common.PaginatedUserResponse;
import org.wso2.carbon.user.core.constants.UserCoreClaimConstants;
import org.wso2.carbon.user.core.constants.UserCoreErrorConstants;
import org.wso2.carbon.user.core.jdbc.JDBCUserStoreManager;
import org.wso2.carbon.user.core.model.Condition;
import org.wso2.carbon.user.core.model.ExpressionAttribute;
import org.wso2.carbon.user.core.model.ExpressionCondition;
import org.wso2.carbon.user.core.model.ExpressionOperation;
import org.wso2.carbon.user.core.model.OperationalCondition;
import org.wso2.carbon.user.core.model.OperationalOperation;
import org.wso2.carbon.user.core.model.UniqueIDUserClaimSearchEntry;
import org.wso2.carbon.user.core.util.UserCoreUtil;
import org.wso2.carbon.user.mgt.RolePermissionException;
import org.wso2.charon3.core.attributes.AbstractAttribute;
import org.wso2.charon3.core.attributes.Attribute;
import org.wso2.charon3.core.attributes.ComplexAttribute;
import org.wso2.charon3.core.attributes.MultiValuedAttribute;
import org.wso2.charon3.core.attributes.SimpleAttribute;
import org.wso2.charon3.core.config.SCIMConfigConstants;
import org.wso2.charon3.core.config.SCIMSystemSchemaExtensionBuilder;
import org.wso2.charon3.core.config.SCIMUserSchemaExtensionBuilder;
import org.wso2.charon3.core.exceptions.BadRequestException;
import org.wso2.charon3.core.exceptions.CharonException;
import org.wso2.charon3.core.exceptions.ConflictException;
import org.wso2.charon3.core.exceptions.ForbiddenException;
import org.wso2.charon3.core.exceptions.NotFoundException;
import org.wso2.charon3.core.exceptions.NotImplementedException;
import org.wso2.charon3.core.extensions.UserManager;
import org.wso2.charon3.core.objects.Group;
import org.wso2.charon3.core.objects.Role;
import org.wso2.charon3.core.objects.RoleV2;
import org.wso2.charon3.core.objects.User;
import org.wso2.charon3.core.objects.plainobjects.UsersGetResponse;
import org.wso2.charon3.core.objects.plainobjects.GroupsGetResponse;
import org.wso2.charon3.core.protocol.ResponseCodeConstants;
import org.wso2.charon3.core.schema.AttributeSchema;
import org.wso2.charon3.core.schema.SCIMConstants;
import org.wso2.charon3.core.schema.SCIMDefinitions;
import org.wso2.charon3.core.schema.SCIMResourceSchemaManager;
import org.wso2.charon3.core.schema.SCIMResourceTypeSchema;
import org.wso2.charon3.core.utils.AttributeUtil;
import org.wso2.charon3.core.utils.ResourceManagerUtil;
import org.wso2.charon3.core.utils.codeutils.ExpressionNode;
import org.wso2.charon3.core.utils.codeutils.Node;
import org.wso2.charon3.core.utils.codeutils.OperationNode;
import org.wso2.charon3.core.utils.codeutils.PatchOperation;
import org.wso2.charon3.core.utils.codeutils.SearchRequest;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.AbstractMap;
import java.util.AbstractSet;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.apache.commons.collections.CollectionUtils.isNotEmpty;
import static org.wso2.carbon.identity.application.authentication.framework.util.FrameworkConstants.ACCOUNT_DISABLED_CLAIM_URI;
import static org.wso2.carbon.identity.application.authentication.framework.util.FrameworkConstants.ACCOUNT_LOCKED_CLAIM_URI;
import static org.wso2.carbon.identity.authorization.common.AuthorizationUtil.validateOperationScopes;
import static org.wso2.carbon.identity.core.util.IdentityCoreConstants.MULTI_ATTRIBUTE_SEPARATOR;
import static org.wso2.carbon.identity.organization.management.service.constant.OrganizationManagementConstants.ErrorMessages.ERROR_CODE_EMAIL_DOMAIN_ASSOCIATED_WITH_DIFFERENT_ORGANIZATION;
import static org.wso2.carbon.identity.organization.management.service.constant.OrganizationManagementConstants.ErrorMessages.ERROR_CODE_EMAIL_DOMAIN_NOT_MAPPED_TO_ORGANIZATION;
import static org.wso2.carbon.identity.password.policy.constants.PasswordPolicyConstants.ErrorMessages.ERROR_CODE_LOADING_PASSWORD_POLICY_CLASSES;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants.BULK_CREATE_GROUP_OP;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants.BULK_CREATE_USER_OP;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants.BULK_DELETE_GROUP_OP;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants.BULK_DELETE_USER_OP;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants.BULK_UPDATE_GROUP_OP;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants.BULK_UPDATE_USER_OP;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants.SCIM_ENTERPRISE_USER_CLAIM_DIALECT;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants.SCIM_LEGACY_ENTERPRISE_USER;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants.SCIM_SYSTEM_USER_CLAIM_DIALECT;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonUtils.buildAgentSchema;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonUtils.buildCustomSchema;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonUtils.buildSystemSchema;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonUtils.getCustomSchemaURI;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonUtils.isReturnConflictOnClaimUniquenessViolationEnabled;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonUtils
        .isFilterUsersAndGroupsOnlyFromPrimaryDomainEnabled;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonUtils.isFilteringEnhancementsEnabled;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonUtils.isNotifyUserstoreStatusEnabled;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonUtils.mandateDomainForGroupNamesInGroupsResponse;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonUtils
        .mandateDomainForUsernamesAndGroupNamesInResponse;
import static org.wso2.carbon.identity.scim2.common.utils.SCIMCommonUtils.prependDomain;
import static org.wso2.carbon.identity.workflow.mgt.util.WorkflowErrorConstants.ErrorMessages.
        ERROR_CODE_USER_WF_ALREADY_EXISTS;
import static org.wso2.carbon.identity.workflow.mgt.util.WorkflowErrorConstants.ErrorMessages.
        ERROR_CODE_USER_WF_USER_NOT_FOUND;
import static org.wso2.carbon.user.core.UserCoreConstants.ClaimTypeURIs.IDENTITY_CLAIM_URI;
import static org.wso2.carbon.user.core.UserCoreConstants.INTERNAL_ROLES_CLAIM;
import static org.wso2.carbon.user.core.constants.UserCoreErrorConstants.ErrorMessages.ERROR_CODE_NON_EXISTING_USER;

public class SCIMUserManager implements UserManager {

    private static final String FILTERING_DELIMITER = "*";
    private static final String SQL_FILTERING_DELIMITER = "%";
    private static final String ERROR_CODE_INVALID_USERNAME = "31301";
    private static final String ERROR_CODE_INVALID_CREDENTIAL = "30003";
    private static final String ERROR_CODE_USER_ALREADY_EXISTS = "30004";
    private static final String ERROR_CODE_DUPLICATE_WHILE_ADDING_A_USER = "31309";
    private static final String ERROR_MSG_USER_ALREADY_EXISTS = "Username: %s already exists in the system.";
    private static final String ERROR_CODE_INVALID_CREDENTIAL_DURING_UPDATE = "36001";
    private static final String ERROR_CODE_PASSWORD_HISTORY_VIOLATION = "22001";
    private static final String ERROR_CODE_PASSWORD_POLICY_VIOLATION = "20035";
    private static final String ERROR_CODE_INVALID_ROLE_NAME = "30011";
    private static final Log log = LogFactory.getLog(SCIMUserManager.class);
    private static final String SQL_AND_SCIM_FILTER_METACHARACTERS = "%_*?";
    private AbstractUserStoreManager carbonUM;
    private ClaimManager carbonClaimManager;
    private String tenantDomain;
    private ClaimMetadataManagementService claimMetadataManagementService;
    private String primaryIdentifierClaim;
    private PreUpdateProfileActionExecutor preUpdateProfileActionExecutor;
    private static final int MAX_ITEM_LIMIT_UNLIMITED = -1;
    private static final String ENABLE_PAGINATED_USER_STORE = "SCIM.EnablePaginatedUserStore";
    private static final String SERVICE_PROVIDER = "serviceProvider";
    private final String SERVICE_PROVIDER_TENANT_DOMAIN = "serviceProviderTenantDomain";

    // Additional wso2 user schema properties.
    private static final String DISPLAY_NAME_PROPERTY = "displayName";
    private static final String DISPLAY_ORDER_PROPERTY = "displayOrder";
    private static final String REGULAR_EXPRESSION_PROPERTY = "regEx";
    private static final String EXCLUDED_USER_STORES_PROPERTY = "excludedUserStores";
    private static final String SUPPORTED_BY_DEFAULT_PROPERTY = "supportedByDefault";
    private static final String ATTRIBUTE_PROFILES_PROPERTY = "profiles";
    private static final String SHARED_PROFILE_VALUE_RESOLVING_METHOD_PROPERTY = "sharedProfileValueResolvingMethod";
    private static final String ROLES_CLAIM = "http://wso2.org/claims/roles";
    private static final String GROUPS_CLAIM = "http://wso2.org/claims/groups";
    private static final String LOCATION_CLAIM = "http://wso2.org/claims/location";
    private static final String LAST_MODIFIED_CLAIM = "http://wso2.org/claims/modified";
    private static final String RESOURCE_TYPE_CLAIM = "http://wso2.org/claims/resourceType";
    private static final String USERNAME_CLAIM = "http://wso2.org/claims/username";
    private static final String ROLE_CLAIM = "http://wso2.org/claims/role";
    private boolean removeDuplicateUsersInUsersResponseEnabled = isRemoveDuplicateUsersInUsersResponseEnabled();
    private static final String INPUT_FORMAT_DATA_FORMAT_PROPERTY = "format";

    private static final String MAX_LIMIT_RESOURCE_TYPE_NAME = "response-max-limit-configurations";
    private static final String MAX_LIMIT_RESOURCE_NAME = "user-response-limit";

    private static final String EMAIL_ADDRESS_CLAIM_URI = "http://wso2.org/claims/emailaddress";
    private static final String MOBILE_CLAIM_URI = "http://wso2.org/claims/mobile";
    private static final String VERIFIED_EMAIL_ADDRESSES_CLAIM_URI = "http://wso2.org/claims/verifiedEmailAddresses";
    private static final String VERIFIED_MOBILE_NUMBERS_CLAIM_URI = "http://wso2.org/claims/verifiedMobileNumbers";

    private static final String COMPATIBILITY_SETTING_GROUP_SCIM2 = "scim2";
    private static final String COMPATIBILITY_SETTING_DISABLE_PASSWORD_UPDATE_IN_ME_ENDPOINT =
            "disablePasswordUpdateInMeEndpoint";
    private static final String COMPATIBILITY_SETTING_ENFORCE_READ_ONLY_ATTRIBUTES =
            "enforceReadOnlyAttributes";
    /*
     * Claims in this set are used to trigger specific identity management flows.
     * While their values can be updated via SCIM PATCH or PUT requests,
     * these claims are considered immutable in terms of presence — they must not be deleted.
     * Only value updates are allowed.
     * For example, account enable/disable is managed via http://wso2.org/claims/identity/accountDisabled claim.
     */
    private static final List<String> USER_ACCOUNT_STATE_MANAGEMENT_FLOW_CLAIMS =
            Arrays.asList(ACCOUNT_LOCKED_CLAIM_URI, ACCOUNT_DISABLED_CLAIM_URI);

    private static final List<String> VERIFICATION_TRIGGERING_CLAIMS =
            Arrays.asList(VERIFIED_EMAIL_ADDRESSES_CLAIM_URI, VERIFIED_MOBILE_NUMBERS_CLAIM_URI);

    @Deprecated
    public SCIMUserManager(UserStoreManager carbonUserStoreManager, ClaimManager claimManager) {

        carbonUM = (AbstractUserStoreManager) carbonUserStoreManager;
        carbonClaimManager = claimManager;
    }

    public SCIMUserManager(UserStoreManager carbonUserStoreManager,
                           ClaimMetadataManagementService claimMetadataManagementService, String tenantDomain) {

        this.carbonUM = (AbstractUserStoreManager) carbonUserStoreManager;
        this.tenantDomain = tenantDomain;
        this.claimMetadataManagementService = claimMetadataManagementService;
        this.preUpdateProfileActionExecutor = new PreUpdateProfileActionExecutor();
    }

    @Override
    public User createUser(User user, Map<String, Boolean> requiredAttributes)
            throws CharonException, ConflictException, BadRequestException, ForbiddenException {

        String userStoreName = null;
        try {
            validateOperationScopes(BULK_CREATE_USER_OP);
            String userStoreDomainFromSP = getUserStoreDomainFromSP();
            if (userStoreDomainFromSP != null) {
                userStoreName = userStoreDomainFromSP;
            }
        } catch (IdentityApplicationManagementException e) {
            throw new CharonException("Error retrieving User Store name. ", e);
        } catch (org.wso2.carbon.identity.authorization.common.exception.ForbiddenException e) {
            throw new ForbiddenException(
                    "User does not have permission to create a user in the user store: " +
                            userStoreName, e.getMessage());
        }

        StringBuilder userName = new StringBuilder();

        if (StringUtils.isNotBlank(userStoreName)) {

            // If we have set a user store under provisioning configuration - we should only use that.
            String currentUserName = user.getUserName();
            currentUserName = UserCoreUtil.removeDomainFromName(currentUserName);
            user.setUserName(userName.append(userStoreName)
                    .append(CarbonConstants.DOMAIN_SEPARATOR).append(currentUserName)
                    .toString());
        }

        String userStoreDomainName = IdentityUtil.extractDomainFromName(user.getUserName());
        if (!user.getUserName().contains(CarbonConstants.DOMAIN_SEPARATOR) &&
                !UserCoreConstants.PRIMARY_DEFAULT_DOMAIN_NAME.equalsIgnoreCase(userStoreDomainName)) {
            user.setUserName(IdentityUtil.addDomainToName(user.getUserName(), userStoreDomainName));
        }

        if (StringUtils.isNotBlank(userStoreDomainName) && !isSCIMEnabled(userStoreDomainName)) {
            throw new CharonException("Cannot add user through scim to user store " + ". SCIM is not " +
                    "enabled for user store " + userStoreDomainName);
        }

        Map<String, String> claimsInLocalDialect = Collections.emptyMap();
        Map<String, String> fullClaimMap = new HashMap<>();
        try {

            // Persist in carbon user store.
            if (log.isDebugEnabled()) {
                log.debug("Creating user: " + user.getUserName());
            }

            // Remove the existing SCIM id attribute as we are going to use the one generated from the user core.
            user.getAttributeList().remove(SCIMConstants.CommonSchemaConstants.ID);

            // Set thread local property to signal the downstream SCIMUserOperationListener
            // about the provisioning route.
            SCIMCommonUtils.setThreadLocalIsManagedThroughSCIMEP(true);
            Map<String, String> claimsMap = AttributeMapper.getClaimsMap(user);

            // Skip groups attribute since we map groups attribute to actual groups in ldap.
            // and do not update it as an attribute in user schema.
            claimsMap.remove(SCIMConstants.UserSchemaConstants.GROUP_URI);

            // Skip roles list since we map SCIM groups to local roles internally. It shouldn't be allowed to
            // manipulate SCIM groups from user endpoint as this attribute has a mutability of "readOnly". Group
            // changes must be applied via Group Resource.
            if (claimsMap.containsKey(SCIMConstants.UserSchemaConstants.ROLES_URI + "." + SCIMConstants.DEFAULT)) {
                claimsMap.remove(SCIMConstants.UserSchemaConstants.ROLES_URI);
            }

            // If we have the user id, we can check the user from it instead of username.
            boolean isExistingUser = false;
            if (StringUtils.isNotEmpty(user.getId())) {
                isExistingUser = carbonUM.isExistingUserWithID(user.getId());
            } else {
                if (isLoginIdentifiersEnabled() && StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim())) {
                    String[] existingUserList = carbonUM.getUserList(getPrimaryLoginIdentifierClaim(),
                            UserCoreUtil.removeDomainFromName(user.getUserName()), null);
                    if (ArrayUtils.isNotEmpty(existingUserList)) {
                        isExistingUser = true;
                    }
                } else {
                    isExistingUser = carbonUM.isExistingUser(user.getUserName());
                }
            }

            if (isExistingUser) {
                String error = "User with the name: " +  maskIfRequired(user.getUserName()) +
                        " already exists in the system.";
                throw new ConflictException(error);
            }

            claimsMap.remove(SCIMConstants.UserSchemaConstants.USER_NAME_URI);

            claimsInLocalDialect = SCIMCommonUtils.convertSCIMtoLocalDialect(claimsMap);

            for (Map.Entry<String, String> entry : claimsInLocalDialect.entrySet()) {
                fullClaimMap.put(entry.getKey(), entry.getValue());
            }

            org.wso2.carbon.user.core.common.User coreUser = null;
            /*Provide a preferred primary login identifier.Generate a unique user id as the immutable identifier of
             the user instead of human readable username. The primary login identifier claim value will be the
             human readable username.*/
            if (isLoginIdentifiersEnabled()) {
                String immutableUserIdentifier = getUniqueUserID();
                String primaryLoginIdentifier = getPrimaryLoginIdentifierClaim();
                if (StringUtils.isNotBlank(primaryLoginIdentifier)) {
                    if (claimsInLocalDialect.containsKey(primaryLoginIdentifier)) {
                        if (claimsInLocalDialect.get(primaryLoginIdentifier)
                                .equals(UserCoreUtil.removeDomainFromName(user.getUserName()))) {
                            coreUser = carbonUM.addUserWithID(immutableUserIdentifier,
                                    user.getPassword(), null, claimsInLocalDialect, null);
                        } else {
                            throw new BadRequestException(
                                    "The claim value for " + primaryLoginIdentifier + " " +
                                            "and username should be same.");
                        }
                    } else {
                        claimsInLocalDialect.put(getPrimaryLoginIdentifierClaim(),
                                UserCoreUtil.removeDomainFromName(user.getUserName()));
                        coreUser = carbonUM.addUserWithID(immutableUserIdentifier,
                                user.getPassword(), null, claimsInLocalDialect, null);
                    }
                }
            } else {
                // Create the user in the user core.
                coreUser = carbonUM.addUserWithID(user.getUserName(),
                        user.getPassword(), null, claimsInLocalDialect, null);
            }

            if (coreUser == null) {
                coreUser = carbonUM.getUser(null, user.getUserName());
                // TODO: If a user is added when a workflow engagement related to add user event exists, the created
                //  user does not have an ID. Until fixed properly, we use this property to identify whether a workflow
                //  engagement exists. Please check issue : https://github.com/wso2/product-is/issues/10442
                if (coreUser != null && StringUtils.isBlank(coreUser.getUserID())) {
                    return user;
                }
            }

            // We use the generated unique ID of the user core user as the SCIM ID.
            user.setId(coreUser.getUserID());

            if (log.isDebugEnabled()) {
                log.debug("User: " + user.getUserName() + " and with ID " + user.getId() +
                        "  is created through SCIM.");
            }

            // Get Claims related to SCIM claim dialect
            Map<String, String> scimToLocalClaimsMap = SCIMCommonUtils.getSCIMtoLocalMappings();

            // Get required SCIM Claims in local claim dialect.
            List<String> requiredClaimsInLocalDialect = getRequiredClaimsInLocalDialect(scimToLocalClaimsMap,
                    requiredAttributes);

            // Get the user from the user store in order to get the default attributes during the user creation
            // response.
            user = this.getSCIMUser(coreUser, requiredClaimsInLocalDialect, scimToLocalClaimsMap, claimsInLocalDialect);

            // Set the schemas of the SCIM user.
            user.setSchemas(this);

            if (isCompleteRegistrationFlow(fullClaimMap)) {
                publishEventOnUserRegistrationSuccess(user, claimsInLocalDialect, tenantDomain, userStoreDomainName);
            }

        } catch (UserStoreClientException e) {
            handleAndThrowClientExceptionForActionFailure(e);
            String errorMessage = String.format("Error in adding the user: " + maskIfRequired(user.getUserName()) +
                    ". %s", e.getMessage());
            if (log.isDebugEnabled()) {
                log.debug(errorMessage, e);
            }
            if (isResourceLimitReachedError(e)) {
                handleResourceLimitReached();
            }
            if (isAgentResourceLimitError(e, user.getUserName())) {
                handleAgentResourceLimitReached();
            }
            handleAndThrowClientExceptionForDuplicateClaim(e, errorMessage);
            publishEventOnUserRegistrationFailure(user, e.getErrorCode(), e.getMessage(), claimsInLocalDialect);
            throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_VALUE);
        } catch (UserStoreException e) {
            // Sometimes client exceptions are wrapped in the super class.
            // Therefore, checking for possible client exception.
            Throwable ex = ExceptionUtils.getRootCause(e);
            if (ex instanceof UserStoreClientException || ex instanceof WorkflowException) {
                String errorMessage = String.format("Error in adding the user: " + maskIfRequired(user.getUserName())
                        + ". %s", ex.getMessage());
                if (log.isDebugEnabled()) {
                    log.debug(errorMessage, ex);
                }
                if (ex instanceof UserStoreClientException && isResourceLimitReachedError((UserStoreClientException) ex)) {
                    handleResourceLimitReached();
                }
                if (ex instanceof UserStoreClientException &&
                        isAgentResourceLimitError((UserStoreClientException) ex, user.getUserName())) {
                    handleAgentResourceLimitReached();
                }

                publishEventOnUserRegistrationFailure(user, ResponseCodeConstants.INVALID_VALUE, ex.getMessage(),
                        claimsInLocalDialect);
                throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_VALUE);
            }

            // Handle UserStoreException thrown with a duplicate-user error code from the user store
            // (e.g. NameAlreadyBoundException from LDAP caught and rethrown with the error code).
            String errorCode = (e instanceof org.wso2.carbon.user.core.UserStoreException)
                    ? ((org.wso2.carbon.user.core.UserStoreException) e).getErrorCode() : null;
            if ((e.getMessage() != null && e.getMessage().contains(ERROR_CODE_USER_ALREADY_EXISTS))
                    || ERROR_CODE_USER_ALREADY_EXISTS.equals(errorCode)
                    || ERROR_CODE_DUPLICATE_WHILE_ADDING_A_USER.equals(errorCode)) {
                String duplicateUserErrorMessage = String.format(ERROR_MSG_USER_ALREADY_EXISTS,
                        maskIfRequired(user.getUserName()));
                log.debug(duplicateUserErrorMessage);
                throw new ConflictException(duplicateUserErrorMessage);
            }

            try {
                handleErrorsOnUserNameAndPasswordPolicy(e);
                boolean isThrowUserStoreExceptionOnUserCreationErrorEnabled = Boolean.parseBoolean(IdentityUtil.
                        getProperty(SCIMCommonConstants.SCIM2_THROW_USER_STORE_EXCEPTION_ON_USER_CREATION_ERROR));
                String errorMessage = "Error in adding the user: " + maskIfRequired(user.getUserName()) +
                        " to the user store.";
                if (isThrowUserStoreExceptionOnUserCreationErrorEnabled) {
                    throw resolveError(e, errorMessage);
                } else {
                    log.error(errorMessage, e);
                }
            } catch (BadRequestException | CharonException exception) {
                publishEventOnUserRegistrationFailure(user, exception.getScimType(), exception.getDetail(),
                        claimsInLocalDialect);
                throw exception;
            }
        } catch (NotImplementedException e) {
            throw new CharonException("Error in getting user information from Carbon User Store", e);
        }
        return user;
    }

    /**
     * Iterate through the registered error resolver implementations and try to resolve the error.
     * If couldn't resolve, default CharonException will be returned with 500 Status code.
     *
     * @param e User store exception to be resolved.
     * @return Resolved charon exception.
     */
    private CharonException resolveError(UserStoreException e, String defaultMsg) {

        if (log.isDebugEnabled()) {
            log.debug(e);
        }
        for (SCIMUserStoreErrorResolver resolver : SCIMCommonComponentHolder.getScimUserStoreErrorResolverList()) {
            SCIMUserStoreException scimUserStoreException = resolver.resolve(e);
            if (scimUserStoreException != null) {
                CharonException charonException = new CharonException();
                charonException.setDetail(scimUserStoreException.getMessage());
                charonException.setStatus(scimUserStoreException.getHttpStatusCode());
                return charonException;
            }
        }
        // If all resolvers failed to resolve, log error and throw 500 status error.
        log.error(defaultMsg, e);
        return new CharonException(defaultMsg, e);
    }

    private void handleErrorsOnRoleNamePolicy(Throwable e) throws BadRequestException {

        if (e != null && e instanceof UserStoreException && (e.getMessage().contains(ERROR_CODE_INVALID_ROLE_NAME))) {
            throw new BadRequestException(e.getMessage(), ResponseCodeConstants.INVALID_VALUE);
        }
    }

    private void handleErrorsOnUserNameAndPasswordPolicy(Throwable e)
            throws BadRequestException, CharonException {

        int i = 0; // this variable is used to avoid endless loop if the e.getCause never becomes null.
        while (e != null && i < 10) {

            if (e instanceof UserStoreException && (e.getMessage().contains(ERROR_CODE_INVALID_USERNAME) ||
                    e.getMessage().contains(ERROR_CODE_INVALID_CREDENTIAL) || e.getMessage().contains
                    (ERROR_CODE_INVALID_CREDENTIAL_DURING_UPDATE))) {
                throw new BadRequestException(e.getMessage(), ResponseCodeConstants.INVALID_VALUE);
            }
            if (e instanceof PolicyViolationException) {
                if (StringUtils.equals(ERROR_CODE_PASSWORD_POLICY_VIOLATION, ((PolicyViolationException) e)
                        .getErrorCode()) && SCIMCommonUtils.isErrorCodeForPasswordPolicyViolationEnabled()) {
                    throw new BadRequestException(ERROR_CODE_PASSWORD_POLICY_VIOLATION + " - " + e.getMessage(),
                            ResponseCodeConstants.INVALID_VALUE);
                }
                throw new BadRequestException(e.getMessage(), ResponseCodeConstants.INVALID_VALUE);
            }
            if ((e instanceof IdentityEventException) && StringUtils
                    .equals(ERROR_CODE_PASSWORD_HISTORY_VIOLATION, ((IdentityEventException) e).getErrorCode())) {
                throw new BadRequestException(ERROR_CODE_PASSWORD_HISTORY_VIOLATION + " - " + e.getMessage(),
                        ResponseCodeConstants.INVALID_VALUE);
            }
            if (e instanceof org.wso2.carbon.user.core.UserStoreException) {
                String errorCode = ((org.wso2.carbon.user.core.UserStoreException) e).getErrorCode();
                if (StringUtils.equals(errorCode,
                        (ERROR_CODE_EMAIL_DOMAIN_ASSOCIATED_WITH_DIFFERENT_ORGANIZATION.getCode())) ||
                        StringUtils.equals(errorCode, ERROR_CODE_EMAIL_DOMAIN_NOT_MAPPED_TO_ORGANIZATION.getCode())) {
                    throw new BadRequestException(e.getMessage(), ResponseCodeConstants.INVALID_VALUE);
                }
                if (StringUtils.equals(errorCode, ERROR_CODE_LOADING_PASSWORD_POLICY_CLASSES.getCode())) {
                    String message = "Error occurred while loading Password Policies. The configured password-pattern " +
                            "regex is invalid. Please verify and correct your regex syntax.";
                    throw new CharonException(message);
                }
            }
            e = e.getCause();
            i++;
        }
    }

    private void throwUserNotFoundError(String userId) throws NotFoundException {

        // Resource with given id not found
        if (log.isDebugEnabled()) {
            log.debug("User with id: " + userId + " not found.");
        }
        throw new NotFoundException();
    }

    @Override
    public User getUser(String userId, Map<String, Boolean> requiredAttributes) throws CharonException {

        if (log.isDebugEnabled()) {
            log.debug("Retrieving user: " + userId);
        }

        User scimUser;
        try {
            //get the user name of the user with this id
            String userIdLocalClaim = SCIMCommonUtils.getSCIMtoLocalMappings().get(SCIMConstants
                    .CommonSchemaConstants.ID_URI);
            org.wso2.carbon.user.core.common.User coreUser = null;
            if (StringUtils.isNotBlank(userIdLocalClaim)) {
                coreUser = carbonUM.getUserWithID(userId, null, UserCoreConstants.DEFAULT_PROFILE);
            }

            if (coreUser == null) {
                if (log.isDebugEnabled()) {
                    log.debug("User with SCIM id: " + userId + " does not exist in the system.");
                }
                return null;
            } else {
                //get Claims related to SCIM claim dialect
                Map<String, String> scimToLocalClaimsMap = SCIMCommonUtils.getSCIMtoLocalMappings();
                List<String> requiredClaimsInLocalDialect = getRequiredClaimsInLocalDialect(scimToLocalClaimsMap,
                        requiredAttributes);
                //we assume (since id is unique per user) only one user exists for a given id
                scimUser = this.getSCIMUser(coreUser, requiredClaimsInLocalDialect, scimToLocalClaimsMap, null);
                //set the schemas of the scim user
                scimUser.setSchemas(this);
                if (log.isDebugEnabled()) {
                    log.debug("User: " + scimUser.getUserName() + " is retrieved through SCIM.");
                }
            }
        } catch (UserStoreException e) {
            String errMsg = "Error in getting user information from Carbon User Store for user: " + userId;
            if (isNotifyUserstoreStatusEnabled()) {
                throw resolveError(e, errMsg + ". " + e.getMessage());
            } else {
                throw resolveError(e, errMsg);
            }
        } catch (BadRequestException | NotImplementedException e) {
           throw new CharonException("Error in getting user information from Carbon User Store", e);
        }
        return scimUser;
    }

    @Override
    public void deleteUser(String userId)
            throws NotFoundException, CharonException, BadRequestException, ForbiddenException {

        if (log.isDebugEnabled()) {
            log.debug("Deleting user: " + userId);
        }
        // Get the username of the user with this id.
        org.wso2.carbon.user.core.common.User coreUser = null;
        String userName = null;
        try {
            validateOperationScopes(BULK_DELETE_USER_OP);

            // Set thread local property to signal the downstream SCIMUserOperationListener
            // about the provisioning route.
            SCIMCommonUtils.setThreadLocalIsManagedThroughSCIMEP(true);
            String userIdLocalClaim = SCIMCommonUtils.getSCIMtoLocalMappings().get(SCIMConstants
                    .CommonSchemaConstants.ID_URI);

            if (StringUtils.isNotBlank(userIdLocalClaim)) {
                coreUser = carbonUM.getUserWithID(userId, null, UserCoreConstants.DEFAULT_PROFILE);
            }

            String userStoreDomainFromSP = null;
            try {
                userStoreDomainFromSP = getUserStoreDomainFromSP();
            } catch (IdentityApplicationManagementException e) {
                throw new CharonException("Error retrieving User Store name. ", e);
            }

            if (coreUser == null) {
                // Resource with given id not found
                throwUserNotFoundError(userId);
            } else if (userStoreDomainFromSP != null &&
                    !(userStoreDomainFromSP
                            .equalsIgnoreCase(coreUser.getUserStoreDomain()))) {
                throw new CharonException("User : " + maskIfRequired(coreUser.getUsername()) + " is not belong to " +
                        "user store " + userStoreDomainFromSP + ". Hence user updating fail.");
            } else {
                // We assume (since id is unique per user) only one user exists for a given id.
                userName = coreUser.getUsername();
                String userStoreDomainName = coreUser.getUserStoreDomain();

                // Check if SCIM is enabled for the user store.
                if (!isSCIMEnabled(userStoreDomainName)) {
                    throw new CharonException("Cannot delete user: " + maskIfRequired(userName) + " through SCIM from" +
                            " user store: " + userStoreDomainName + ". SCIM is not enabled for user store: " +
                            userStoreDomainName);
                }
                carbonUM.deleteUserWithID(coreUser.getUserID());
                if (log.isDebugEnabled()) {
                    log.debug("User: " + userName + " is deleted through SCIM.");
                }
            }

        } catch (UserStoreClientException e) {
            String errorMessage;
            if (isNotifyUserstoreStatusEnabled()) {
                errorMessage = String.format("Error occurred while deleting user with ID: %s. %s",
                        userId, e.getMessage());
            } else {
                errorMessage = "Error occurred while deleting user with ID: " + userId;
            }
            throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_VALUE);
        } catch (org.wso2.carbon.user.core.UserStoreException e) {
            if (e.getMessage().contains(ERROR_CODE_NON_EXISTING_USER.getCode())) {
                throwUserNotFoundError(userId);
            }
            String errorCode = e.getErrorCode();
            if (ERROR_CODE_USER_WF_ALREADY_EXISTS.getCode().equals(errorCode) ||
                    ERROR_CODE_USER_WF_USER_NOT_FOUND.getCode().equals(errorCode)) {
                throw new BadRequestException(e.getMessage(), ResponseCodeConstants.INVALID_VALUE);
            }
            String errorMessage;
            if (isNotifyUserstoreStatusEnabled()) {
                errorMessage = String.format("Error occurred while deleting user with ID: %s. %s",
                        userId, e.getMessage());
            } else {
                errorMessage = "Error occurred while deleting user with ID: " + userId;
            }
            /*
            There are scenarios where the client exceptions are wrapped in the super class.Therefore checking for
            possible client exception.
             */
            Throwable ex = ExceptionUtils.getRootCause(e);
            if (ex instanceof UserStoreClientException) {
                throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_VALUE);
            }
            throw resolveError(e, errorMessage);
        } catch (org.wso2.carbon.identity.authorization.common.exception.ForbiddenException e) {
            throw new ForbiddenException("User does not have permission to delete user: " +
                    maskIfRequired(userName) + " from the user store.", e.getMessage());
        }
    }

    @Override
    @Deprecated
    public UsersGetResponse listUsersWithGET(Node rootNode, int startIndex, int count, String sortBy, String sortOrder,
                                         String domainName, Map<String, Boolean> requiredAttributes)
            throws CharonException, NotImplementedException, BadRequestException {

        if (sortBy != null || sortOrder != null) {
            throw new NotImplementedException("Sorting is not supported");
        } else if (rootNode != null) {
            return filterUsers(rootNode, requiredAttributes, startIndex, count, sortBy, sortOrder, domainName);
        } else {
            return listUsers(requiredAttributes, startIndex, count, sortBy, sortOrder, domainName);
        }
    }

    @Override
    public UsersGetResponse listUsersWithGET(Node rootNode, Integer startIndex, Integer count, String sortBy,
                                         String sortOrder, String domainName, Map<String, Boolean> requiredAttributes)
            throws CharonException, NotImplementedException, BadRequestException {

        // Validate that the specified user store domain exists and is active.
        // If the provided domain is missing or disabled, throw a BadRequestException.
        if (StringUtils.isNotEmpty(domainName) && carbonUM.getSecondaryUserStoreManager(domainName) == null) {
            String errorMessage = String.format(
                    "Invalid user store domain: '%s'. The specified domain does not exist or is currently disabled.",
                    domainName);
            throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_VALUE);
        }

        // Validate NULL value for startIndex.
        startIndex = handleStartIndexEqualsNULL(startIndex);
        if (sortBy != null || sortOrder != null) {
            throw new NotImplementedException("Sorting is not supported");
        } else if (count != null && count == 0) {
            return new UsersGetResponse(0, Collections.emptyList());
        } else if (rootNode != null) {
            return filterUsers(rootNode, requiredAttributes, startIndex, count, sortBy, sortOrder, domainName);
        } else {
            return listUsers(requiredAttributes, startIndex, count, sortBy, sortOrder, domainName);
        }
    }

    @Override
    public UsersGetResponse listUsersWithPost(SearchRequest searchRequest, Map<String, Boolean> requiredAttributes)
            throws CharonException, NotImplementedException, BadRequestException {

        int count = searchRequest.getCount();

        try {
            if (!SCIMCommonUtils.isConsiderServerWideUserEndpointMaxLimitEnabled()) {
                Resource maxLimitResource = getResourceByTenantId(carbonUM.getTenantId());
                if (maxLimitResource != null) {
                    int maxLimit = maxLimitResource.getAttributes().stream()
                            .filter(item -> "userResponseMaxLimit".equals(item.getKey()))
                            .map(org.wso2.carbon.identity.configuration.mgt.core.model.Attribute::getValue)
                            .findFirst()
                            .map(Integer::parseInt)
                            .orElse(count);  // Use the local count variable
                    count = Math.min(count, maxLimit);
                }
            } else {
                count = SCIMCommonUtils.validateCountParameter(count);
            }
        } catch (org.wso2.carbon.user.core.UserStoreException e) {
            log.error("Error occurred while getting the tenant name", e);
        }

        return listUsersWithGET(searchRequest.getFilter(), (Integer) searchRequest.getStartIndex(),
                (Integer) count, searchRequest.getSortBy(), searchRequest.getSortOder(),
                searchRequest.getDomainName(), requiredAttributes);
    }

    private Resource getResourceByTenantId(int tenantId) throws org.wso2.carbon.user.core.UserStoreException {

        try {
            return SCIMCommonComponentHolder.getConfigurationManager()
                    .getResourceByTenantId(tenantId, MAX_LIMIT_RESOURCE_TYPE_NAME, MAX_LIMIT_RESOURCE_NAME);
        } catch (ConfigurationManagementException e) {
            if (log.isDebugEnabled()) {
                log.debug("The user response maximum limit is not configured for the tenant: " +
                        tenantId);
            }
            return null;
        }
    }

    /**
     * Method to list users for given conditions.
     *
     * @param requiredAttributes Required attributes for the response
     * @param offset             Starting index of the count
     * @param limit              Counting value
     * @param sortBy             SortBy
     * @param sortOrder          Sorting order
     * @param domainName         Name of the user store
     * @return User list with detailed attributes
     * @throws CharonException Error while listing users
     * @throws BadRequestException
     */
    private UsersGetResponse listUsers(Map<String, Boolean> requiredAttributes, int offset, Integer limit,
                                   String sortBy, String sortOrder, String domainName) throws CharonException,
            BadRequestException {

        List<User> scimUsers = new ArrayList<>();
        // Handle limit equals NULL scenario.
        limit = handleLimitEqualsNULL(limit);
        Set<org.wso2.carbon.user.core.common.User> coreUsers;
        long totalUsers = 0;
        if (StringUtils.isNotEmpty(domainName)) {
            if (canPaginate(offset, limit)) {
                coreUsers = listUsernames(offset, limit, sortBy, sortOrder, domainName);
                if (SCIMCommonUtils.isConsiderTotalRecordsForTotalResultOfLDAPEnabled() &&
                        !isJDBCUserStore(domainName)) {
                    int maxLimit = Integer.MAX_VALUE;
                    if (SCIMCommonUtils.isConsiderMaxLimitForTotalResultEnabled()) {
                        maxLimit = getMaxLimit(domainName);
                    }
                    totalUsers = getUsersCountForListUsers(1, maxLimit, domainName);
                } else {
                    totalUsers = getTotalUsers(domainName);
                }
            } else {
                coreUsers = listUsernamesUsingLegacyAPIs(domainName);
                if (!SCIMCommonUtils.isConsiderMaxLimitForTotalResultEnabled()) {
                    totalUsers = getTotalUsers(domainName);
                }
            }
        } else {
            if (canPaginate(offset, limit)) {
                coreUsers = listUsernamesAcrossAllDomains(offset, limit, sortBy, sortOrder);
                if (SCIMCommonUtils.isConsiderTotalRecordsForTotalResultOfLDAPEnabled()) {
                    int maxLimit = Integer.MAX_VALUE;
                    if (SCIMCommonUtils.isConsiderMaxLimitForTotalResultEnabled()) {
                        maxLimit = getMaxLimit(domainName);
                    }
                    totalUsers = getUsersCountForListUsers(1, maxLimit, domainName);
                } else {
                    totalUsers = getTotalUsersFromAllUserStores();
                }
            } else {
                coreUsers = listUsernamesAcrossAllDomainsUsingLegacyAPIs();
                if (!SCIMCommonUtils.isConsiderMaxLimitForTotalResultEnabled()) {
                    totalUsers += getTotalUsersFromAllUserStores();
                }
            }
        }

        if (coreUsers.isEmpty()) {
            if (log.isDebugEnabled()) {
                String message = String.format("There are no users who comply with the requested conditions: "
                        + "startIndex = %d, count = %d", offset, limit);
                if (StringUtils.isNotEmpty(domainName)) {
                    message = String.format(message + ", domain = %s", domainName);
                }
                log.debug(message);
            }
        } else {
            scimUsers = getUserDetails(coreUsers, requiredAttributes);
            if (totalUsers != 0) {
                totalUsers = Math.toIntExact(totalUsers); // Set total number of results to 0th index.
            } else {
                totalUsers = scimUsers.size();
            }
        }
        return getDetailedUsers(scimUsers, (int) totalUsers);
    }

    private long getTotalUsersFromAllUserStores() throws CharonException {

        long totalUsers = 0;
        String[] userStoreDomainNames = getDomainNames();
        boolean canCountTotalUserCount = canCountTotalUserCount(userStoreDomainNames);
        if (canCountTotalUserCount) {
            for (String userStoreDomainName : userStoreDomainNames) {
                totalUsers += getTotalUsers(userStoreDomainName);
            }
        }
        return totalUsers;
    }

    private boolean canCountTotalUserCount(String[] userStoreDomainNames) {

        for (String userStoreDomainName : userStoreDomainNames) {
            if (!isJDBCUserStore(userStoreDomainName)) {
                return false;
            }
        }
        return true;
    }

    private boolean isJDBCUserStore(String userStoreDomainName) {

        AbstractUserStoreManager secondaryUserStoreManager = (AbstractUserStoreManager) carbonUM
                .getSecondaryUserStoreManager(userStoreDomainName);
        return secondaryUserStoreManager instanceof JDBCUserStoreManager;
    }

    private long getTotalUsers(String domainName) throws CharonException {

        long totalUsers = 0;
        AbstractUserStoreManager secondaryUserStoreManager = null;
        if (StringUtils.isNotBlank(domainName)) {
            secondaryUserStoreManager = (AbstractUserStoreManager) carbonUM
                    .getSecondaryUserStoreManager(domainName);
        }
        try {
            if (secondaryUserStoreManager instanceof JDBCUserStoreManager) {
                totalUsers = secondaryUserStoreManager.countUsersWithClaims(USERNAME_CLAIM, "*");
            }
        } catch (org.wso2.carbon.user.core.UserStoreException e) {
            throw resolveError(e, "Error while getting total user count in domain: " + domainName);
        }
        return totalUsers;
    }

    private long getTotalUsers(ExpressionNode node, String domainName) throws CharonException {

        long totalUsers = 0;
        AbstractUserStoreManager secondaryUserStoreManager = null;
        if (StringUtils.isNotBlank(domainName)) {
            secondaryUserStoreManager = (AbstractUserStoreManager) carbonUM
                    .getSecondaryUserStoreManager(domainName);
        }
        try {
            if (secondaryUserStoreManager instanceof JDBCUserStoreManager) {
                if (node != null && node.getOperation() != null && SCIMCommonConstants.EQ.equals(node.getOperation())) {
                    totalUsers = secondaryUserStoreManager.countUsersWithClaims(node.getValue(), node.getOperation());
                } else {
                    totalUsers = secondaryUserStoreManager.countUsersWithClaims(USERNAME_CLAIM, SCIMCommonConstants.ANY);
                }
            }
        } catch (org.wso2.carbon.user.core.UserStoreException e) {
            throw resolveError(e, "Error while getting total user count in domain: " + domainName);
        }
        return totalUsers;
    }

    /**
     * Method to decide whether to paginate based on the offset and the limit in the request.
     *
     * @param offset Starting index of the count
     * @param limit  Counting value
     * @return true if pagination is possible, false otherwise
     */
    private boolean canPaginate(int offset, int limit) {

        return (offset != 1 || limit != 0);
    }

    /**
     * Method to list paginated usernames from a specific user store using new APIs.
     *
     * @param offset     Starting index of the count
     * @param limit      Counting value
     * @param sortBy     SortBy
     * @param sortOrder  Sorting order
     * @param domainName Name of the user store
     * @return Paginated usernames list
     * @throws CharonException Error while listing usernames
     * @throws BadRequestException
     */
    private Set<org.wso2.carbon.user.core.common.User> listUsernames(int offset, int limit, String sortBy,
                                                                     String sortOrder, String domainName)
            throws CharonException, BadRequestException {

        if (isPaginatedUserStoreAvailable()) {
            if (limit == 0) {
                limit = getMaxLimit(domainName);
            }
            // Operator SW set with USERNAME and empty string to get all users.
            ExpressionCondition exCond = new ExpressionCondition(ExpressionOperation.SW.toString(),
                    ExpressionAttribute.USERNAME.toString(), "");
            return filterUsernames(exCond, offset, limit, sortBy, sortOrder, domainName);
        } else {
            if (log.isDebugEnabled()) {
                log.debug(String.format(
                        "%s is not an instance of PaginatedUserStoreManager. Therefore pagination is not supported.",
                        domainName));
            }
            throw new CharonException(String.format("Pagination is not supported for %s.", domainName));
        }
    }

    /**
     * Method to list usernames of all users from a specific user store using legacy APIs.
     *
     * @param domainName Name of the user store
     * @return Usernames list
     * @throws CharonException Error while listing usernames
     * @throws BadRequestException
     */
    private Set<org.wso2.carbon.user.core.common.User> listUsernamesUsingLegacyAPIs(String domainName)
            throws CharonException, BadRequestException {

        Set<org.wso2.carbon.user.core.common.User> users = null;
        try {
            Map<String, String> scimToLocalClaimsMap = SCIMCommonUtils.getSCIMtoLocalMappings();
            String userIdLocalClaim = scimToLocalClaimsMap.get(SCIMConstants.CommonSchemaConstants.ID_URI);
            String claimValue = domainName.toUpperCase() + CarbonConstants.DOMAIN_SEPARATOR + SCIMCommonConstants.ANY;
            if (StringUtils.isNotBlank(userIdLocalClaim)) {
                if (removeDuplicateUsersInUsersResponseEnabled) {
                    users = new TreeSet<>(Comparator
                            .comparing(org.wso2.carbon.user.core.common.User::getFullQualifiedUsername));
                } else {
                    users = new LinkedHashSet<>();
                }
                users.addAll(carbonUM.getUserListWithID(userIdLocalClaim, claimValue, null));
            }
            return users;
        } catch (UserStoreClientException e) {
            String errorMessage = String.format("Error while listing usernames from domain: %s. %s", domainName,
                    e.getMessage());
            if (log.isDebugEnabled()) {
                log.debug(errorMessage, e);
            }
            throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_VALUE);
        } catch (UserStoreException e) {
            // Sometimes client exceptions are wrapped in the super class.
            // Therefore checking for possible client exception.
            Throwable ex = ExceptionUtils.getRootCause(e);
            if (ex instanceof UserStoreClientException) {
                String errorMessage = String.format("Error while listing usernames from domain: %s. %s", domainName,
                        ex.getMessage());
                if (log.isDebugEnabled()) {
                    log.debug(errorMessage, ex);
                }
                throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_VALUE);
            }
            throw new CharonException(String.format("Error while listing usernames from domain: %s.", domainName), e);
        }
    }

    /**
     * Method to list paginated usernames from all user stores using new APIs.
     *
     * @param offset    Starting index of the count
     * @param limit     Counting value
     * @param sortBy    SortBy
     * @param sortOrder Sorting order
     * @return Paginated usernames list
     * @throws CharonException Pagination not support
     * @throws BadRequestException
     */
    private Set<org.wso2.carbon.user.core.common.User> listUsernamesAcrossAllDomains(int offset, int limit,
                                                                                     String sortBy, String sortOrder)
            throws CharonException, BadRequestException {

        Set<org.wso2.carbon.user.core.common.User> users;
        if (isPaginatedUserStoreAvailable()) {
            if (limit == 0) {
                users = listUsernamesAcrossAllDomainsUsingLegacyAPIs();
                if (removeDuplicateUsersInUsersResponseEnabled) {
                    users = new TreeSet<>(paginateUsers(users, limit, offset));
                } else {
                    users = new LinkedHashSet<>(paginateUsers(users, limit, offset));
                }
            } else {
                ExpressionCondition condition = new ExpressionCondition(ExpressionOperation.SW.toString(),
                        ExpressionAttribute.USERNAME.toString(), "");
                users = filterUsersFromMultipleDomains(null, offset, limit, sortBy, sortOrder, condition);
            }
        } else {
            if (log.isDebugEnabled()) {
                log.debug(" The user store is not a paginated user store manager. Therefore pagination "
                        + "is not supported.");
            }
            throw new CharonException("Pagination is not supported.");
        }
        return users;
    }

    /**
     * Method to list usernames of all users across all user stores using legacy APIs.
     *
     * @return Usernames list
     * @throws CharonException Error while listing usernames
     */
    private Set<org.wso2.carbon.user.core.common.User> listUsernamesAcrossAllDomainsUsingLegacyAPIs()
            throws CharonException {

        Set<org.wso2.carbon.user.core.common.User> users = null;
        try {
            Map<String, String> scimToLocalClaimsMap = SCIMCommonUtils.getSCIMtoLocalMappings();
            String userIdLocalClaim = scimToLocalClaimsMap.get(SCIMConstants.CommonSchemaConstants.ID_URI);
            if (StringUtils.isNotBlank(userIdLocalClaim)) {
                if (removeDuplicateUsersInUsersResponseEnabled) {
                    users = new TreeSet<>(Comparator
                            .comparing(org.wso2.carbon.user.core.common.User::getFullQualifiedUsername));
                } else {
                    users = new LinkedHashSet<>();
                }
                users.addAll(carbonUM.getUserListWithID(userIdLocalClaim, SCIMCommonConstants.ANY, null));
            }
            return users;
        } catch (UserStoreException e) {
            throw resolveError(e, "Error while listing users across all domains.");
        }
    }

    /**
     * Method to get user details of usernames.
     *
     * @param coreUsers          Array of usernames
     * @param requiredAttributes Required attributes for the response
     * @return User list with detailed attributes
     * @throws CharonException Error while retrieving users
     */
    private List<User> getUserDetails(Set<org.wso2.carbon.user.core.common.User> coreUsers,
                                        Map<String, Boolean> requiredAttributes)
            throws CharonException, BadRequestException {

        List<User> users = new ArrayList<>();
        try {
            Map<String, String> scimToLocalClaimsMap = SCIMCommonUtils.getSCIMtoLocalMappings();
            List<String> requiredClaims = getOnlyRequiredClaims(scimToLocalClaimsMap.keySet(), requiredAttributes);
            List<String> requiredClaimsInLocalDialect;
            if (MapUtils.isNotEmpty(scimToLocalClaimsMap)) {
                scimToLocalClaimsMap.keySet().retainAll(requiredClaims);
                requiredClaimsInLocalDialect = new ArrayList<>(scimToLocalClaimsMap.values());
            } else {
                requiredClaimsInLocalDialect = new ArrayList<>();
            }

            Set<User> scimUsers;
            if (isPaginatedUserStoreAvailable()) {
                // Retrieve all SCIM users at once.
                scimUsers = this.getSCIMUsers(coreUsers, requiredClaimsInLocalDialect, scimToLocalClaimsMap,
                        requiredAttributes);
                users.addAll(scimUsers);
            } else {
                // Retrieve SCIM users one by one.
                retrieveSCIMUsers(users, coreUsers, requiredClaimsInLocalDialect, scimToLocalClaimsMap);
            }
        } catch (UserStoreException e) {
            throw resolveError(e, "Error while retrieving users from user store.");
        }
        return users;
    }

    private void retrieveSCIMUsers(List<User> users, Set<org.wso2.carbon.user.core.common.User> coreUsers,
                                   List<String> requiredClaims, Map<String, String> scimToLocalClaimsMap)
            throws CharonException, BadRequestException {

        for (org.wso2.carbon.user.core.common.User coreUser : coreUsers) {

            if (coreUser.getUsername().contains(UserCoreConstants.NAME_COMBINER)) {
                coreUser.setUsername(coreUser.getUsername().split("\\" + UserCoreConstants.NAME_COMBINER)[0]);
            }

            String userStoreDomainName = coreUser.getUserStoreDomain();
            if (isSCIMEnabled(userStoreDomainName)) {
                if (log.isDebugEnabled()) {
                    log.debug("SCIM is enabled for the user-store domain : " + userStoreDomainName + ". "
                            + "Including user : " + coreUser.getUsername() + " in the response.");
                }

                User scimUser = this.getSCIMUser(coreUser, requiredClaims, scimToLocalClaimsMap, null);
                if (scimUser != null) {
                    Map<String, Attribute> attrMap = scimUser.getAttributeList();
                    if (attrMap != null && !attrMap.isEmpty()) {
                        users.add(scimUser);
                    }
                }
            } else {
                if (log.isDebugEnabled()) {
                    log.debug("SCIM is disabled for the user-store domain : " + userStoreDomainName + ". "
                            + "Hence user : " + coreUser.getUsername()
                            + " in this domain is excluded in the response.");
                }
            }
        }
    }

    @Override
    public User updateUser(User user, Map<String, Boolean> requiredAttributes) throws CharonException,
            BadRequestException, ForbiddenException, ConflictException {

        try {
            validateOperationScopes(BULK_UPDATE_USER_OP);
            if (log.isDebugEnabled()) {
                log.debug("Updating user: " + user.getUserName());
            }

            // Set thread local property to signal the downstream SCIMUserOperationListener
            // about the provisioning route.
            SCIMCommonUtils.setThreadLocalIsManagedThroughSCIMEP(true);
            //get user claim values
            Map<String, String> claims = AttributeMapper.getClaimsMap(user);

            // Check if username of the updating user existing in the userstore.
            try {
                String userStoreDomainFromSP = getUserStoreDomainFromSP();
                SCIMResourceTypeSchema schema = SCIMResourceSchemaManager.getInstance().getUserResourceSchema();
                User oldUser = this.getUser(user.getId(), ResourceManagerUtil.getAllAttributeURIs(schema));
                if (userStoreDomainFromSP != null && !userStoreDomainFromSP
                        .equalsIgnoreCase(IdentityUtil.extractDomainFromName(oldUser.getUserName()))) {
                    throw new CharonException("User : " + maskIfRequired(oldUser.getUserName()) + " is not belong to " +
                            "user store " + userStoreDomainFromSP + ". Hence user updating fail.");
                }
                if (getUserStoreDomainFromSP() != null &&
                        !UserCoreConstants.PRIMARY_DEFAULT_DOMAIN_NAME.equalsIgnoreCase(getUserStoreDomainFromSP())) {
                    user.setUserName(IdentityUtil
                            .addDomainToName(UserCoreUtil.removeDomainFromName(user.getUserName()),
                                    getUserStoreDomainFromSP()));
                }
                String username = user.getUsername();
                String oldUsername = oldUser.getUsername();
                if (!IdentityUtil.isUserStoreInUsernameCaseSensitive(oldUser.getUsername())) {
                    username = username.toLowerCase();
                    oldUsername = oldUsername.toLowerCase();
                }
                /*If primary login identifier configuration is enabled,username value can be another claim and it
                could be modifiable.*/
                if (!(isLoginIdentifiersEnabled() && StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim()))) {
                    // This is handled here as the IS is still not capable of updating the username via SCIM.
                    if (!StringUtils.equals(username, oldUsername)) {
                        if (log.isDebugEnabled()) {
                            log.debug("Failing the request as attempting to modify username. Old username: "
                                    + oldUser.getUserName() + ", new username: " + user.getUserName());
                        }

                        throw new BadRequestException("Attribute userName cannot be modified.",
                                ResponseCodeConstants.MUTABILITY);
                    }
                }
            } catch (IdentityApplicationManagementException e) {
                throw new CharonException("Error retrieving User Store name. ", e);
            }

            boolean isExistingUser;
            if (StringUtils.isNotEmpty(user.getId())) {
                isExistingUser = carbonUM.isExistingUserWithID(user.getId());
            } else {
                isExistingUser = carbonUM.isExistingUser(user.getUserName());
            }

            if (log.isDebugEnabled()) {
                log.debug("User existence check for userID: " + user.getId() +
                        ", exists: " + isExistingUser);
            }

            if (!isExistingUser) {
                throw new CharonException("User name is immutable in carbon user store.");
            }

            // Skip groups attribute since we map groups attribute to actual groups in ldap.
            // and do not update it as an attribute in user schema.
            claims.remove(SCIMConstants.UserSchemaConstants.GROUP_URI);

            // Skip roles list since we map SCIM groups to local roles internally. It shouldn't be allowed to
            // manipulate SCIM groups from user endpoint as this attribute has a mutability of "readOnly". Group
            // changes must be applied via Group Resource.
            if (claims.containsKey(SCIMConstants.UserSchemaConstants.ROLES_URI + "." + SCIMConstants.DEFAULT)) {
                claims.remove(SCIMConstants.UserSchemaConstants.ROLES_URI);
            }

            claims.remove(SCIMConstants.UserSchemaConstants.USER_NAME_URI);

            // Since we are already populating last_modified claim value from SCIMUserOperationListener, we need to
            // remove this claim value which is coming from charon-level.
            claims.remove(SCIMConstants.CommonSchemaConstants.LAST_MODIFIED_URI);

            // Location is a meta attribute of user object.
            claims.remove(SCIMConstants.CommonSchemaConstants.LOCATION_URI);

            // Resource-Type is a meta attribute of user object.
            claims.remove(SCIMConstants.CommonSchemaConstants.RESOURCE_TYPE_URI);

            Map<String, String> scimToLocalClaimsMap = SCIMCommonUtils.getSCIMtoLocalMappings();
            if (log.isDebugEnabled() && MapUtils.isEmpty(scimToLocalClaimsMap)) {
                log.debug("SCIM to Local Claim mappings list is empty for userID: " + user.getId());
            }
            List<String> requiredClaims = getOnlyRequiredClaims(scimToLocalClaimsMap.keySet(), requiredAttributes);
            List<String> requiredClaimsInLocalDialect;
            if (MapUtils.isNotEmpty(scimToLocalClaimsMap)) {
                scimToLocalClaimsMap.keySet().retainAll(requiredClaims);
                requiredClaimsInLocalDialect = new ArrayList<>(scimToLocalClaimsMap.values());
            } else {
                if (log.isDebugEnabled()) {
                    log.debug("SCIM to Local Claim mappings list is empty.");
                }
                requiredClaimsInLocalDialect = new ArrayList<>();
            }

            // Get existing user claims.
            Map<String, String> oldClaimList = carbonUM.getUserClaimValuesWithID(user.getId(),
                    requiredClaimsInLocalDialect.toArray(new String[0]), null);

            oldClaimList.remove(USERNAME_CLAIM);
            oldClaimList.remove(ROLES_CLAIM);
            oldClaimList.remove(GROUPS_CLAIM);
            oldClaimList.remove(LOCATION_CLAIM);
            oldClaimList.remove(LAST_MODIFIED_CLAIM);
            oldClaimList.remove(RESOURCE_TYPE_CLAIM);

            // Get user claims mapped from SCIM dialect to WSO2 dialect.
            Map<String, String> claimValuesInLocalDialect =
                    SCIMCommonUtils.convertSCIMtoLocalDialect(claims, oldClaimList);
            // If the primary login identifier claim is enabled, pass that as a claim for userstoremanger.
            if (isLoginIdentifiersEnabled() && StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim())) {
                claimValuesInLocalDialect.put(getPrimaryLoginIdentifierClaim(),
                        UserCoreUtil.removeDomainFromName(user.getUsername()));
            }

            // If password is updated, set it separately.
            if (user.getPassword() != null) {
                boolean hasEnteredCredentialUpdateFlow = false;
                try {
                    hasEnteredCredentialUpdateFlow = enterSubFlow(Flow.Name.CREDENTIAL_UPDATE);
                    carbonUM.updateCredentialByAdminWithID(user.getId(), user.getPassword());
                    publishEvent(user, IdentityEventConstants.Event.POST_UPDATE_CREDENTIAL_BY_SCIM, false);
                } finally {
                    if (hasEnteredCredentialUpdateFlow) {
                        IdentityContext.getThreadLocalIdentityContext().exitFlow();
                    }
                }
            }

            updateUserClaims(user, oldClaimList, claimValuesInLocalDialect);

            if (log.isDebugEnabled()) {
                log.debug("User: " + user.getUserName() + " updated through SCIM.");
            }
            return getUser(user.getId(), requiredAttributes);
        } catch (UserStoreClientException e) {
            handleAndThrowClientExceptionForActionFailure(e);
            String errorMessage = String.format("Error while updating attributes of user. %s", e.getMessage());
            if (log.isDebugEnabled()) {
                log.debug(errorMessage, e);
            }
            handleAndThrowClientExceptionForDuplicateClaim(e, errorMessage);
            throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_VALUE);
        } catch (UserStoreException e) {
            String errMsg = "Error while updating attributes of user: " + maskIfRequired(user.getUserName());
            // Sometimes client exceptions are wrapped in the super class.
            // Therefore checking for possible client exception.
            Throwable ex = ExceptionUtils.getRootCause(e);
            if (ex instanceof UserStoreClientException) {
                String errorMessage = String.format("Error while updating attributes of user. %s",
                        ex.getMessage());
                if (log.isDebugEnabled()) {
                    log.debug(errorMessage, ex);
                }
                throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_VALUE);
            }
            handleErrorsOnUserNameAndPasswordPolicy(e);
            log.error(errMsg, e);
            if (isNotifyUserstoreStatusEnabled()) {
                throw resolveError(e, errMsg + ". " + e.getMessage());
            } else {
                throw resolveError(e, errMsg);
            }
        } catch (BadRequestException e) {
            // This is needed as most BadRequests are thrown to charon as
            // CharonExceptions but if there are any bad requests handled
            // due to MUTABILITY at this level we need to properly notify
            // the end party.
            reThrowMutabilityBadRequests(e);

            log.error("Error occurred while trying to update the user", e);
            throw new CharonException("Error occurred while trying to update the user", e);
        } catch (CharonException e) {
            log.error("Error occurred while trying to update the user", e);
            throw new CharonException("Error occurred while trying to update the user", e);
        } catch (org.wso2.carbon.identity.authorization.common.exception.ForbiddenException e) {
            throw new ForbiddenException("User does not have the required permissions to update the user.",
                    e.getMessage());
        }
    }

    /**
     * Update the SCIM user.
     *
     * @param user                           {@link User} object.
     * @param requiredAttributes             A map of required attributes in SCIM schema.
     * @param allSimpleMultiValuedAttributes A List of simple multi-valued attributes in SCIM schema.
     * @return The updated user.
     * @throws CharonException     Exception occurred in charon level.
     * @throws BadRequestException Exception occurred due to a bad request.
     */
    public User updateUser(User user, Map<String, Boolean> requiredAttributes,
                           List<String> allSimpleMultiValuedAttributes) throws CharonException, BadRequestException,
            ConflictException {

        try {
            if (log.isDebugEnabled()) {
                log.debug("Updating user: " + user.getUserName());
            }

             /* Set thread local property to signal the downstream SCIMUserOperationListener
                about the provisioning route. */
            SCIMCommonUtils.setThreadLocalIsManagedThroughSCIMEP(true);
            // Get user claim values.
            Map<String, String> claims = AttributeMapper.getClaimsMap(user);
            // Get claims mapped with simple multi-valued attributes.
            Map<String, String> allSimpleMultiValuedClaims = new HashMap<>();

            for (String simpleMultiValuedAttribute : allSimpleMultiValuedAttributes) {
                allSimpleMultiValuedClaims.put(simpleMultiValuedAttribute, StringUtils.EMPTY);
            }
            Map<String, String> allSimpleMultiValuedClaimsList =
                    SCIMCommonUtils.convertSCIMtoLocalDialect(allSimpleMultiValuedClaims);

            // Check if username of the updating user existing in the userstore.
            try {
                String userStoreDomainFromSP = getUserStoreDomainFromSP();
                SCIMResourceTypeSchema schema = SCIMResourceSchemaManager.getInstance().getUserResourceSchema();
                User oldUser = this.getUser(user.getId(), ResourceManagerUtil.getAllAttributeURIs(schema));
                if (userStoreDomainFromSP != null) {
                    if (!userStoreDomainFromSP
                            .equalsIgnoreCase(IdentityUtil.extractDomainFromName(oldUser.getUserName()))) {
                        String errorMessage = String.format("User : %s does not belong to userstore %s. Hence user " +
                                "updating failed.", maskIfRequired(oldUser.getUserName()), userStoreDomainFromSP);
                        throw new CharonException(errorMessage);
                    }
                    if (!UserCoreConstants.PRIMARY_DEFAULT_DOMAIN_NAME.equalsIgnoreCase(userStoreDomainFromSP)) {
                        user.setUserName(IdentityUtil
                                .addDomainToName(UserCoreUtil.removeDomainFromName(user.getUserName()),
                                        userStoreDomainFromSP));
                    }
                }

                /* If primary login identifier configuration is enabled, username value can be another claim and it
                could be modifiable. */
                if (!(isLoginIdentifiersEnabled() && StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim()))) {
                    // This is handled here as the IS is still not capable of updating the username via SCIM.
                    if (!StringUtils.equals(user.getUserName(), oldUser.getUserName())) {
                        if (log.isDebugEnabled()) {
                            log.debug("Failing the request as attempting to modify username. Old username: "
                                    + oldUser.getUserName() + ", new username: " + user.getUserName());
                        }
                        throw new BadRequestException("Attribute userName cannot be modified.",
                                ResponseCodeConstants.MUTABILITY);
                    }
                }
            } catch (IdentityApplicationManagementException e) {
                throw new CharonException("Error retrieving Userstore name. ", e);
            }

            if (!validateUserExistence(user)) {
                throw new CharonException("User name is immutable in carbon user store.");
            }

            /*
            Skip groups attribute since we map groups attribute to actual groups in ldap.
            and do not update it as an attribute in user schema.
             */
            claims.remove(SCIMConstants.UserSchemaConstants.GROUP_URI);

            /*
            Skip roles list since we map SCIM groups to local roles internally. It shouldn't be allowed to
            manipulate SCIM groups from user endpoint as this attribute has a mutability of "readOnly". Group
            changes must be applied via Group Resource.
             */
            if (claims.containsKey(SCIMConstants.UserSchemaConstants.ROLES_URI + "." + SCIMConstants.DEFAULT)) {
                claims.remove(SCIMConstants.UserSchemaConstants.ROLES_URI);
            }

            claims.remove(SCIMConstants.UserSchemaConstants.USER_NAME_URI);

            /*
            Since we are already populating last_modified claim value from SCIMUserOperationListener, we need to
            remove this claim value which is coming from charon-level.
             */
            claims.remove(SCIMConstants.CommonSchemaConstants.LAST_MODIFIED_URI);

            // Location is a meta attribute of user object.
            claims.remove(SCIMConstants.CommonSchemaConstants.LOCATION_URI);

            // Resource-Type is a meta attribute of user object.
            claims.remove(SCIMConstants.CommonSchemaConstants.RESOURCE_TYPE_URI);

            Map<String, String> scimToLocalClaimsMap = SCIMCommonUtils.getSCIMtoLocalMappings();
            if (log.isDebugEnabled() && MapUtils.isEmpty(scimToLocalClaimsMap)) {
                log.debug("SCIM to Local Claim mappings list is empty for userID: " + user.getId());
            }
            List<String> requiredClaims = getOnlyRequiredClaims(scimToLocalClaimsMap.keySet(), requiredAttributes);
            List<String> requiredClaimsInLocalDialect;
            if (MapUtils.isNotEmpty(scimToLocalClaimsMap)) {
                scimToLocalClaimsMap.keySet().retainAll(requiredClaims);
                requiredClaimsInLocalDialect = new ArrayList<>(scimToLocalClaimsMap.values());
            } else {
                if (log.isDebugEnabled()) {
                    log.debug("SCIM to Local Claim mappings list is empty.");
                }
                requiredClaimsInLocalDialect = new ArrayList<>();
            }

            // Get existing user claims.
            Map<String, String> oldClaimList = carbonUM.getUserClaimValuesWithID(user.getId(),
                    requiredClaimsInLocalDialect.toArray(new String[0]), null);

            oldClaimList.remove(USERNAME_CLAIM);
            oldClaimList.remove(ROLES_CLAIM);
            oldClaimList.remove(GROUPS_CLAIM);
            oldClaimList.remove(LOCATION_CLAIM);
            oldClaimList.remove(LAST_MODIFIED_CLAIM);
            oldClaimList.remove(RESOURCE_TYPE_CLAIM);

            // Get user claims mapped from SCIM dialect to WSO2 dialect.
            Map<String, String> claimValuesInLocalDialect =
                    SCIMCommonUtils.convertSCIMtoLocalDialect(claims, oldClaimList);

            // If the primary login identifier claim is enabled, pass that as a claim for userstoremanger.
            if (isLoginIdentifiersEnabled() && StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim())) {
                claimValuesInLocalDialect.put(getPrimaryLoginIdentifierClaim(),
                        UserCoreUtil.removeDomainFromName(user.getUsername()));
            }

            // If password is updated, set it separately.
            if (user.getPassword() != null) {
                boolean hasEnteredCredentialUpdateFlow = false;
                try {
                    hasEnteredCredentialUpdateFlow = enterSubFlow(Flow.Name.CREDENTIAL_UPDATE);
                    carbonUM.updateCredentialByAdminWithID(user.getId(), user.getPassword());
                    publishEvent(user, IdentityEventConstants.Event.POST_UPDATE_CREDENTIAL_BY_SCIM, true);
                } finally {
                    if (hasEnteredCredentialUpdateFlow) {
                        IdentityContext.getThreadLocalIdentityContext().exitFlow();
                    }
                }
            }

            updateUserClaims(user, oldClaimList, claimValuesInLocalDialect, allSimpleMultiValuedClaimsList);

            if (log.isDebugEnabled()) {
                log.debug("User: " + user.getUserName() + " updated through SCIM.");
            }
            return getUser(user.getId(), requiredAttributes);
        } catch (UserStoreException e) {
            handleAndThrowClientExceptionForActionFailure(e);
            if (e instanceof UserStoreClientException) {
                UserStoreClientException clientException = (UserStoreClientException) e;
                String errorMessage = String.format("Error while updating attributes of user. %s", e.getMessage());
                handleAndThrowClientExceptionForDuplicateClaim(clientException, errorMessage);
            }
            handleErrorsOnUserNameAndPasswordPolicy(e);
            throw resolveError(e, "Error while updating attributes of user: " +
                    maskIfRequired(user.getUserName()));
        } catch (BadRequestException e) {
            /*
            This is needed as most BadRequests are thrown to charon as
            CharonExceptions but if there are any bad requests handled
            due to MUTABILITY at this level we need to properly notify
            the end party.
             */
            reThrowMutabilityBadRequests(e);
            throw new CharonException("Error occurred while trying to update the user: " +
                    maskIfRequired(user.getUserName()), e);
        } catch (CharonException e) {
            throw new CharonException("Error occurred while trying to update the user: " +
                    maskIfRequired(user.getUserName()), e);
        }
    }

    private void handleAndThrowClientExceptionForActionFailure(UserStoreException e) throws BadRequestException {

        /* Note that UserActionExecutionClientException has been wrapped multiple times at this point and needs to be
         unwrapped accordingly. Since there is a possibility of altering the error stack and not constructing the
         failure response correctly, integration tests are added to detect any regressions.
         */
        if (e instanceof UserStoreClientException && UserActionError.PRE_UPDATE_PASSWORD_ACTION_EXECUTION_FAILED
                .equals(((UserStoreClientException) e).getErrorCode()) &&
                e.getCause().getCause().getCause() instanceof UserActionExecutionClientException) {
            UserActionExecutionClientException userActionExecutionClientException =
                    (UserActionExecutionClientException) e.getCause().getCause().getCause();
            throw new BadRequestException(userActionExecutionClientException.getDescription(),
                    userActionExecutionClientException.getError());
        }

        if (e instanceof UserActionExecutionClientException) {
            UserActionExecutionClientException userActionExecutionClientException =
                    (UserActionExecutionClientException) e;
            throw new BadRequestException(userActionExecutionClientException.getDescription(),
                    userActionExecutionClientException.getError());
        }
    }

    /**
     * Checks whether the given UserStoreClientException is a duplicate claim error.
     *
     * @param e UserStoreClientException to check.
     * @return true if it is a duplicate claim error, false otherwise.
     */
    private boolean isDuplicateClaimError(UserStoreClientException e) {

        String errorCode = e.getErrorCode();
        return UniqueClaimConstants.ErrorMessages.ERROR_CODE_DUPLICATE_SINGLE_CLAIM.getCode().equals(errorCode) ||
                UniqueClaimConstants.ErrorMessages.ERROR_CODE_DUPLICATE_MULTIPLE_CLAIMS.getCode().equals(errorCode);
    }

    /**
     * Inspects a UserStoreClientException to see if it represents a duplicate claim error. If the exception is for a
     * duplicate claim and the system is configured to return a 409 Conflict status for such violations,
     * this method will throw a {@link ConflictException}
     *
     * @param exception    UserStoreClientException.
     * @param errorMessage Error message to be thrown.
     * @throws ConflictException If the error is a duplicate claim error and configuration is enabled.
     */
    private void handleAndThrowClientExceptionForDuplicateClaim(UserStoreClientException exception, String errorMessage)
            throws ConflictException {

        if (isDuplicateClaimError(exception) && isReturnConflictOnClaimUniquenessViolationEnabled()) {
            throw new ConflictException(errorMessage);
        }
    }

    /**
     * Method to handle limit equals NULL in a request.
     *
     * @param limit Limit in the request.
     * @return Updated limit.
     */
    private int handleLimitEqualsNULL(Integer limit) {

        // Limit equal to null implies return all users. Return all users scenario handled by the following methods by
        // expecting count as zero.
        if (limit == null) {
            limit = 0;
        }
        return limit;
    }

    /**
     * Filter users using multi-attribute filters or single attribute filters with pagination.
     *
     * @param node               Filter condition tree.
     * @param requiredAttributes Required attributes.
     * @param offset             Starting index of the count.
     * @param limit              Number of required results (count).
     * @param sortBy             SortBy.
     * @param sortOrder          Sort order.
     * @param domainName         Domain that the filter should perform.
     * @return Detailed user list.
     * @throws CharonException Error filtering the users.
     * @throws BadRequestException
     */
    private UsersGetResponse filterUsers(Node node, Map<String, Boolean> requiredAttributes, int offset, Integer limit,
                                     String sortBy, String sortOrder, String domainName) throws CharonException,
            BadRequestException {

        // Handle limit equals NULL scenario.
        limit = handleLimitEqualsNULL(limit);
        sanitizeNodeTree(node);

        // Handle single attribute search.
        if (node instanceof ExpressionNode) {
            return filterUsersBySingleAttribute((ExpressionNode) node, requiredAttributes, offset, limit, sortBy,
                    sortOrder, domainName);
        } else if (node instanceof OperationNode) {
            if (log.isDebugEnabled()) {
                log.debug("Listing users by multi attribute filter");
            }

            // Support multi attribute filtering.
            return getMultiAttributeFilteredUsers(node, requiredAttributes, offset, limit, sortBy, sortOrder,
                    domainName);
        } else {
            throw new CharonException("Unknown operation. Not either an expression node or an operation node.");
        }
    }

    private void sanitizeNodeTree(Node node) {

        if (Boolean.parseBoolean(IdentityUtil.getProperty(SINGLE_CHARACTER_WILDCARD))) {
            return;
        }
        if (node instanceof ExpressionNode) {
            ExpressionNode exp = (ExpressionNode) node;
            String operation = exp.getOperation();
            String value = exp.getValue();

            // Escape SQL wildcards for operations that use LIKE clause.
            if (SCIMCommonConstants.SW.equals(operation) || SCIMCommonConstants.EW.equals(operation)
                    || SCIMCommonConstants.CO.equals(operation)) {
                exp.setValue(IdentityUtil.processSingleCharWildcard(value));
            }
        } else if (node instanceof OperationNode) {
            OperationNode opNode = (OperationNode) node;

            if (opNode.getLeftNode() != null) {
                sanitizeNodeTree(opNode.getLeftNode());
            }
            if (opNode.getRightNode() != null) {
                sanitizeNodeTree(opNode.getRightNode());
            }
        }
    }

    /**
     * Method to filter users for a filter with a single attribute.
     *
     * @param node               Expression node for single attribute filtering
     * @param requiredAttributes Required attributes for the response
     * @param offset             Starting index of the count
     * @param limit              Counting value
     * @param sortBy             SortBy
     * @param sortOrder          Sorting order
     * @param domainName         Domain to run the filter
     * @return User list with detailed attributes
     * @throws CharonException Error while filtering
     * @throws BadRequestException
     */
    private UsersGetResponse filterUsersBySingleAttribute(ExpressionNode node, Map<String, Boolean> requiredAttributes,
                                                      int offset, int limit, String sortBy, String sortOrder,
                                                      String domainName) throws CharonException, BadRequestException {

        Set<org.wso2.carbon.user.core.common.User> users;
        List<User> filteredUsers = new ArrayList<>();

        if (log.isDebugEnabled()) {
            log.debug(String.format("Listing users by filter: %s %s %s", node.getAttributeValue(), node.getOperation(),
                    node.getValue()));
        }
        // Check whether the filter operation is supported by the users endpoint.
        if (isFilteringNotSupported(node.getOperation())) {
            String errorMessage =
                    "Filter operation: " + node.getOperation() + " is not supported for filtering in users endpoint.";
            throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_FILTER);
        }
        domainName = resolveDomainName(domainName, node);
        if (domainName != null && carbonUM.getSecondaryUserStoreManager(domainName) == null) {
            String errorMessage = String.format("Invalid user store domain: %s", domainName);
            throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_VALUE);
        }
        int totalResults = 0;
        try {
            if (limit == 0) {
                limit = getMaxLimit(domainName);
            }

            if (node.getAttributeValue().startsWith(SCIMConstants.UserSchemaConstants.ROLES_URI)) {
                return filterUsersBySingleAttributeOfRoles(node, requiredAttributes, offset, limit, sortBy, sortOrder, domainName);
            }

            // Check which APIs should the filter needs to follow.
            if (isUseLegacyAPIs(limit)) {
                users = filterUsersUsingLegacyAPIs(node, limit, offset, domainName);
                filteredUsers.addAll(getFilteredUserDetails(users, requiredAttributes));
                if (SCIMCommonUtils.isConsiderMaxLimitForTotalResultEnabled()) {
                    return getDetailedUsers(filteredUsers, users.size());
                }
            } else {
                users = filterUsers(node, offset, limit, sortBy, sortOrder, domainName);
                filteredUsers.addAll(getFilteredUserDetails(users, requiredAttributes));
            }
            // Check that total user count matching the client query needs to be calculated.
            if (isJDBCUserStore(domainName) || isAllConfiguredUserStoresJDBC()
                    || SCIMCommonUtils.isConsiderTotalRecordsForTotalResultOfLDAPEnabled()) {
                int maxLimit;
                if (!SCIMCommonUtils.isConsiderMaxLimitForTotalResultEnabled()) {
                    maxLimit = Integer.MAX_VALUE;
                } else {
                    maxLimit = getMaxLimit(domainName);
                }
                // Get total users based on the filter query without depending on pagination params.
                if (SCIMCommonUtils.isGroupBasedUserFilteringImprovementsEnabled() &&
                        (isJDBCUserStore(domainName) || isAllConfiguredUserStoresJDBC())) {
                    // Get the total user count by the filter query.
                    // This is only implemented for JDBC userstores.
                    totalResults += getUserCountByAttribute(node, 1, maxLimit, sortBy, sortOrder, domainName);
                } else {
                    totalResults += getFilteredUsersCount(node, 1, maxLimit, domainName);
                }
            } else {
                totalResults += users.size();
            }
        } catch (NotImplementedException e) {
            String errorMessage = String.format("System does not support filter operator: %s", node.getOperation());
            throw new CharonException(errorMessage, e);
        }
        return getDetailedUsers(filteredUsers, totalResults);
    }

    /**
     * method to get user count by filtering parameter.
     *
     * @param node       Expression node for single attribute filtering
     * @param offset     Starting index of the count
     * @param limit      Counting value
     * @param sortBy     SortBy
     * @param sortOrder  Sorting order
     * @param domainName Domain to run the filter
     * @return User count
     * @throws BadRequestException Exception occurred due to a bad request.
     * @throws CharonException     Error while filtering the users.
     */
    private int getUserCountByAttribute(Node node, int offset, int limit, String sortBy,
                                        String sortOrder, String domainName)
            throws BadRequestException, CharonException {

        return getFilteredUsersCount(node, 1, limit, domainName);
    }

    /**
     * Method to check whether the all configured user stores are JDBC.
     *
     * @return True if all the configured user stores are JDBC. False otherwise.
     */
    private boolean isAllConfiguredUserStoresJDBC() {

        String[] userStoreDomainNames = getDomainNames();
        return canCountTotalUserCount(userStoreDomainNames);
    }

    private int getMaxLimitForTotalResults(String domainName) {

        if (StringUtils.isEmpty(domainName)) {
            domainName = getPrimaryUserStoreDomain();
        }
        int maxLimit = getMaxLimit(domainName);
        if (isJDBCUserStore(domainName) && !SCIMCommonUtils.isConsiderMaxLimitForTotalResultEnabled()) {
            maxLimit = Integer.MAX_VALUE;
        }
        return maxLimit;
    }

    /**
     * Method to resolve the domain name.
     *
     * @param domainName Domain to run the filter
     * @param node       Expression node for single attribute filtering
     * @return Resolved domainName
     * @throws CharonException
     */
    private String resolveDomainName(String domainName, ExpressionNode node) throws CharonException {

        try {
            // Extract the domain name if the domain name is embedded in the filter attribute value.
            domainName = resolveDomainNameInAttributeValue(domainName, node);
        } catch (BadRequestException e) {
            String errorMessage = String.format("Domain parameter: %s in request does not match with the domain " +
                    "name in the attribute value: %s", domainName, maskIfRequired(node.getValue()));
            throw new CharonException(errorMessage, e);
        }
        // Get domain name according to Filter Enhancements properties as in identity.xml
        if (StringUtils.isEmpty(domainName)) {
            domainName = getFilteredDomainName(node);
        }
        return domainName;
    }

    /**
     * Method to decide whether to use new APIs or legacy APIs.
     *
     * @param limit Number of results required for the filter request (limit equals to ZERO will retrieve all users
     *              who matches the filter).
     * @return True if legacy API filtering is needed.
     */
    private boolean isUseLegacyAPIs(int limit) {

        // If the limit is not specified, list all the users using old APIs since the new APIs must have a
        // limit larger than zero.
        if (limit <= 0) {
            return true;
        } else if (!isPaginatedUserStoreAvailable()) {

            // If the userStore does not support above conditions, filter should use old APIs.
            return true;
        }
        return false;
    }

    /**
     * Validate whether filter enhancements are enabled and then return primary default domain name as the domain to
     * be filtered.
     *
     * @param node Expression node
     * @return PRIMARY domainName if property enabled, Null otherwise.
     */
    private String getFilteredDomainName(ExpressionNode node) {

        // Set filter values.
        String attributeName = node.getAttributeValue();
        String filterOperation = node.getOperation();
        String attributeValue = node.getValue();

        String primaryUSDomain = getPrimaryUserStoreDomain();
        if ((isFilterUsersAndGroupsOnlyFromPrimaryDomainEnabled()) && !StringUtils
                .contains(attributeValue, CarbonConstants.DOMAIN_SEPARATOR)) {
            return primaryUSDomain;

        } else if (isFilteringEnhancementsEnabled()) {
            if (SCIMCommonConstants.EQ.equalsIgnoreCase(filterOperation)) {
                if (StringUtils.equals(attributeName, SCIMConstants.UserSchemaConstants.USER_NAME_URI) && !StringUtils
                        .contains(attributeValue, CarbonConstants.DOMAIN_SEPARATOR)) {
                    return primaryUSDomain;
                }
            }
        }
        return null;
    }

    /**
     * Update the domain parameter from the domain in attribute value and update the value in the expression node to the
     * newly extracted value.
     *
     * @param domainName Domain name in the filter request
     * @param node       Expression node
     * @return Domain name extracted from the attribute value
     * @throws BadRequestException Domain miss match in domain parameter and attribute value
     */
    private String resolveDomainNameInAttributeValue(String domainName, ExpressionNode node)
            throws BadRequestException {

        String extractedDomain;
        String attributeName = node.getAttributeValue();
        String filterOperation = node.getOperation();
        String attributeValue = node.getValue();

        if (isDomainNameEmbeddedInAttributeValue(filterOperation, attributeName, attributeValue)) {
            int indexOfDomainSeparator = attributeValue.indexOf(CarbonConstants.DOMAIN_SEPARATOR);
            extractedDomain = attributeValue.substring(0, indexOfDomainSeparator).toUpperCase();

            // Update then newly extracted attribute value in the expression node.
            int startingIndexOfAttributeValue = indexOfDomainSeparator + 1;
            node.setValue(attributeValue.substring(startingIndexOfAttributeValue));

            // Check whether the domain name is equal to the extracted domain name from attribute value.
            if (StringUtils.isNotEmpty(domainName) && StringUtils.isNotEmpty(extractedDomain) && !extractedDomain
                    .equalsIgnoreCase(domainName)) {
                throw new BadRequestException(String.format(
                        " Domain name %s in the domain parameter does not match with the domain name %s in search "
                                + "attribute value of %s claim.", domainName, extractedDomain, attributeName));
            }
            if (StringUtils.isEmpty(domainName) && StringUtils.isNotEmpty(extractedDomain)) {
                if (log.isDebugEnabled())
                    log.debug(String.format("Domain name %s set from the domain name in the attribute value %s ",
                            extractedDomain, attributeValue));
                return extractedDomain;
            }
        }
        return domainName;
    }

    /**
     * Method to verify whether there is a domain in the attribute value.
     *
     * @param filterOperation Operation of the expression node
     * @param attributeName   Attribute name of the expression node
     * @param attributeValue  Value of the expression node
     * @return Whether there is a domain embedded to the attribute value
     */
    private boolean isDomainNameEmbeddedInAttributeValue(String filterOperation, String attributeName,
                                                         String attributeValue) {

        // Checks whether the domain separator is in the attribute value.
        if (StringUtils.contains(attributeValue, CarbonConstants.DOMAIN_SEPARATOR)) {

            // Checks whether the attribute name is username or group uri.
            if (StringUtils.equals(attributeName, SCIMConstants.UserSchemaConstants.USER_NAME_URI) || StringUtils
                    .equals(attributeName, SCIMConstants.UserSchemaConstants.GROUP_URI)) {

                // Checks whether the operator is equal to EQ, SW, EW, CO.
                if (SCIMCommonConstants.EQ.equalsIgnoreCase(filterOperation) || SCIMCommonConstants.SW
                        .equalsIgnoreCase(filterOperation) || SCIMCommonConstants.CO.equalsIgnoreCase(filterOperation)
                        || SCIMCommonConstants.EW.equalsIgnoreCase(filterOperation)) {

                    if (log.isDebugEnabled())
                        log.debug(String.format("Attribute value %s is embedded with a domain in %s claim, ",
                                attributeValue, attributeName));
                    // If all the above conditions are true, then a domain is embedded to the attribute value.
                    return true;
                }
            }
        }
        // If no domain name in the attribute value, return false.
        return false;
    }

    private Set<org.wso2.carbon.user.core.common.User> filterUsersByGroup(Node node, int offset, int limit,
                                                                          String sortBy, String sortOrder,
                                                                          String domainName)
            throws CharonException, BadRequestException {

        // Set filter values.
        String attributeName = ((ExpressionNode) node).getAttributeValue();
        String filterOperation = ((ExpressionNode) node).getOperation();

        // Handle “Not Equal” (ne) filter on the groups attribute.
        if (SCIMCommonConstants.NE.equalsIgnoreCase(filterOperation)) {
            return getFilteredUsersBasedOnDomain(node, offset, limit, sortBy, sortOrder, domainName);
        }

        /*
        If there is a domain and if the domain separator is not found in the attribute value, append the domain
        with the domain separator in front of the new attribute value.
         */
        String attributeValue = UserCoreUtil.addDomainToName(((ExpressionNode) node).getValue(), domainName);

        try {
            List<String> roleNames = getRoleNames(attributeName, filterOperation, attributeValue);
            Set<org.wso2.carbon.user.core.common.User> users = getUserListOfRoles(roleNames);
            users = paginateUsers(users, limit, offset);
            return users;
        } catch (UserStoreException e) {
            String errorMessage = String.format("Error while filtering the users for filter with attribute name: "
                            + "%s, filter operation: %s and attribute value: %s.", attributeName, filterOperation,
                    attributeValue);
            throw resolveError(e, errorMessage);
        }
    }

    /**
     * Method to get users when a filter is used with a single attribute and when the user store is an instance of
     * PaginatedUserStoreManager since the filter API supports an instance of PaginatedUserStoreManager.
     *
     * @param node       Expression or Operation node
     * @param offset     Start index value
     * @param limit      Count value
     * @param sortBy     SortBy
     * @param sortOrder  Sort order
     * @param domainName Domain to perform the search
     * @return User names of the filtered users
     * @throws CharonException Error while filtering
     * @throws BadRequestException
     */
    private Set<org.wso2.carbon.user.core.common.User> filterUsers(Node node, int offset, int limit, String sortBy,
                                                                   String sortOrder, String domainName)
            throws CharonException, BadRequestException {

        // Filter users when filter by group.
        if (!SCIMCommonUtils.isGroupBasedUserFilteringImprovementsEnabled() &&
                SCIMConstants.UserSchemaConstants.GROUP_URI.equals(((ExpressionNode) node).getAttributeValue())) {
            return filterUsersByGroup(node, offset, limit, sortBy, sortOrder, domainName);
        }

        return getFilteredUsersBasedOnDomain(node, offset, limit, sortBy, sortOrder, domainName);
    }

    /**
     * Method to filter users based on domain scope.
     * If domainName is provided, filters from single domain, otherwise filters from all the configured domains.
     *
     * @param node       Expression or Operation node
     * @param offset     Start index value
     * @param limit      Count value
     * @param sortBy     SortBy
     * @param sortOrder  Sort order
     * @param domainName Domain to perform the search
     * @return User names of the filtered users
     * @throws CharonException     Error while filtering
     * @throws BadRequestException Domain miss match in domain parameter and attribute value.
     */
    private Set<org.wso2.carbon.user.core.common.User> getFilteredUsersBasedOnDomain(Node node, int offset, int limit,
                                                                                     String sortBy, String sortOrder,
                                                                                     String domainName)
            throws CharonException, BadRequestException {

        if (StringUtils.isNotEmpty(domainName)) {
            return filterUsernames(createConditionForSingleAttributeFilter(domainName, node), offset, limit,
                    sortBy, sortOrder, domainName);
        } else {
            return filterUsersFromMultipleDomains(node, offset, limit, sortBy, sortOrder, null);
        }
    }

    /**
     * Method to get the count of users from multiple domains.
     *
     * @param offset   The starting index for counting users.
     * @param maxLimit The maximum number of users to be counted.
     * @return The total count of users  across all specified domains.
     * @throws CharonException     Error while filtering the users.
     * @throws BadRequestException Domain miss match in domain parameter and attribute value.
     */
    private int getUsersCountForListUsers(int offset, int maxLimit, String domainName)
            throws CharonException, BadRequestException {

        ExpressionCondition condition = new ExpressionCondition(ExpressionOperation.SW.toString(),
                ExpressionAttribute.USERNAME.toString(), "");
        if (StringUtils.isNotEmpty(domainName)) {
            return getFilteredUserCountFromSingleDomain(condition, offset, maxLimit, domainName);
        } else {
            // Filter users when the domain is not set in the request. Then filter through multiple domains.
            String[] userStoreDomainNames = getDomainNames();
            int filteredUsersCount = 0;
            for (String userStoreDomainName : userStoreDomainNames) {
                try {
                    if (isJDBCUserStore(userStoreDomainName)) {
                        filteredUsersCount += (int) getTotalUsers(userStoreDomainName);
                    } else {
                        filteredUsersCount +=
                                getFilteredUserCountFromSingleDomain(condition, offset, maxLimit, userStoreDomainName);
                    }
                } catch (CharonException e) {
                    log.error("Error occurred while getting the users count for domain: " + userStoreDomainName, e);
                }
            }
            return filteredUsersCount;
        }
    }

    /**
     * Method to perform a multiple domain search when the domain is not specified in the request. The same function
     * can be used to listing users by passing a condition for conditionForListingUsers parameter.
     *
     * @param node                     Expression or Operation node (set the value to null when method is used for
     *                                 list users)
     * @param offset                   Start index value
     * @param limit                    Count value
     * @param sortBy                   SortBy
     * @param sortOrder                Sort order
     * @param conditionForListingUsers Condition for listing users when the function is used to list users except for
     *                                 filtering. For filtering this value should be set to NULL.
     * @return User names of the filtered users
     */
    private Set<org.wso2.carbon.user.core.common.User> filterUsersFromMultipleDomains(Node node, int offset, int limit,
                                                                                      String sortBy, String sortOrder,
                                                                                      Condition
                                                                                              conditionForListingUsers)
            throws CharonException, BadRequestException {

        // Filter users when the domain is not set in the request. Then filter through multiple domains.
        String[] userStoreDomainNames = getDomainNames();
        Set<org.wso2.carbon.user.core.common.User> filteredUsernames;
        if (removeDuplicateUsersInUsersResponseEnabled) {
            filteredUsernames = new TreeSet<>(Comparator
                    .comparing(org.wso2.carbon.user.core.common.User::getFullQualifiedUsername));
        } else {
            filteredUsernames = new LinkedHashSet<>();
        }
        Condition condition;
        for (String userStoreDomainName : userStoreDomainNames) {

            // Check for a user listing scenario. (For filtering this value will be set to NULL)
            if (conditionForListingUsers == null) {

                if (isLoginIdentifiersEnabled() && SCIMConstants.UserSchemaConstants.USER_NAME_URI
                        .equals(((ExpressionNode) node).getAttributeValue())) {
                    try {
                        ((ExpressionNode) node).setAttributeValue(getScimUriForPrimaryLoginIdentifier(node));
                    } catch (org.wso2.carbon.user.core.UserStoreException e) {
                        throw new CharonException("Error in retrieving scim to local mappings.", e);
                    }
                }
                // Create filter condition for each domain for single attribute filter.
                condition = createConditionForSingleAttributeFilter(userStoreDomainName, node);
            } else {
                condition = conditionForListingUsers;
            }

            // Filter users for given condition and domain.
            Set<org.wso2.carbon.user.core.common.User> coreUsers;
            try {
                coreUsers = filterUsernames(condition, offset, limit, sortBy, sortOrder, userStoreDomainName);
            } catch (CharonException e) {
                log.error("Error occurred while getting the users list for domain: " + userStoreDomainName, e);
                continue;
            }
            // Calculating new offset and limit parameters.
            int numberOfFilteredUsers = coreUsers.size();
            if (numberOfFilteredUsers <= 0 && offset > 1) {
                if (log.isDebugEnabled()) {
                    log.debug(String.format("Filter returned no results for original offset: %d.", offset));
                }
                offset = calculateOffset(condition, offset, sortBy, sortOrder, userStoreDomainName);
            } else {
                // Returned user names size > 0 implies there are users in that domain which is larger than
                // the offset.
                offset = 1;
                limit = calculateLimit(limit, numberOfFilteredUsers);
            }
            filteredUsernames.addAll(coreUsers);

            // If the limit is changed then filtering needs to be stopped.
            if (limit == 0) {
                break;
            }
        }
        return filteredUsernames;
    }

    /**
     * Method to update the count(limit) when iterating a filter across all domains.
     *
     * @param limit                 Counting value (limit)
     * @param numberOfFilteredUsers Amount of users filtered in the search
     * @return Calculated new limit (count)
     */
    private int calculateLimit(int limit, int numberOfFilteredUsers) {

        int newLimit = limit - numberOfFilteredUsers;
        if (limit < 0) {
            newLimit = 0;
        }

        if (log.isDebugEnabled()) {
            log.debug(String.format("New limit: %d calculated using initial offset: %d and filtered user count: %d. ",
                    newLimit, limit, numberOfFilteredUsers));
        }
        return newLimit;
    }

    /**
     * Method to update the offset when iterating a filter across all domains.
     *
     * @param condition  Condition of the single attribute filter
     * @param offset     Starting index
     * @param sortBy     Sort by
     * @param sortOrder  Sort order
     * @param domainName Domain to be filtered
     * @return New calculated offset
     * @throws CharonException Error while filtering the domain from index 1 to offset
     */
    private int calculateOffset(Condition condition, int offset, String sortBy, String sortOrder, String domainName)
            throws CharonException, BadRequestException {

        if (log.isDebugEnabled()) {
            log.debug(String.format("Checking for number of matches from the beginning to the original offset: %d for "
                    + "the same filter and updating the new offset.", offset));
        }
        // Starting index of the filter
        int initialOffset = 1;

        // Checking the number of matches till the original offset.
        int skippedUserCount;
        Set<org.wso2.carbon.user.core.common.User> skippedUsers =
                filterUsernames(condition, initialOffset, offset, sortBy, sortOrder, domainName);

        skippedUserCount = skippedUsers.size();

        // Calculate the new offset and return
        return offset - skippedUserCount;
    }

    /**
     * Method to get users when a filter domain is known.
     *
     * @param condition  Condition of the single attribute filter
     * @param offset     Start index value
     * @param limit      Count value
     * @param sortBy     SortBy
     * @param sortOrder  Sort order
     * @param domainName Domain to perform the search
     * @return User names of the filtered users
     * @throws CharonException Error while filtering
     */
    private Set<org.wso2.carbon.user.core.common.User> filterUsernames(Condition condition, int offset, int limit,
                                                                       String sortBy, String sortOrder,
                                                                       String domainName)
            throws CharonException, BadRequestException {

        if (log.isDebugEnabled()) {
            log.debug(String.format("Filtering users in domain : %s with limit: %d and offset: %d.", domainName, limit,
                    offset));
        }
        try {
            Set<org.wso2.carbon.user.core.common.User> users;
            if (removeDuplicateUsersInUsersResponseEnabled) {
                users = new TreeSet<>(
                        Comparator.comparing(org.wso2.carbon.user.core.common.User::getFullQualifiedUsername));
                users.addAll(carbonUM.getUserListWithID(condition, domainName, UserCoreConstants.DEFAULT_PROFILE, limit,
                        offset, sortBy, sortOrder));
            } else {
                List<org.wso2.carbon.user.core.common.User> usersList =
                        carbonUM.getUserListWithID(condition, domainName, UserCoreConstants.DEFAULT_PROFILE, limit,
                                offset, sortBy, sortOrder);
                users = new LinkedHashSet<>(usersList);
            }
            return users;
        } catch (UserStoreClientException e) {
            String errorMessage = String.format("Error while retrieving users for the domain: %s with limit: %d and " +
                    "offset: %d. %s", domainName, limit, offset, e.getMessage());
            if (log.isDebugEnabled()) {
                log.debug(errorMessage, e);
            }
            throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_VALUE);
        } catch (UserStoreException e) {
            // Sometimes client exceptions are wrapped in the super class.
            // Therefore checking for possible client exception.
            Throwable ex = ExceptionUtils.getRootCause(e);
            if (ex instanceof UserStoreClientException) {
                String errorMessage = String.format("Error in obtaining role names from user store. %s",
                        ex.getMessage());
                if (log.isDebugEnabled()) {
                    log.debug(errorMessage, ex);
                }
                throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_VALUE);
            }
            String errorMessage = String
                    .format("Error while retrieving users for the domain: %s with limit: %d and offset: %d.",
                            domainName, limit, offset);
            throw resolveError(e, errorMessage);
        }
    }

    /**
     * Method is to create a condition for a single attribute filter when the node and the domain name is passed.
     *
     * @param domainName Domain name of the user store to be filtered
     * @param node       Node of the single attribute filter
     * @return Condition for the single attribute filter
     * @throws CharonException
     */
    private Condition createConditionForSingleAttributeFilter(String domainName, Node node) throws CharonException {

        if (log.isDebugEnabled()) {
            log.debug("Creating condition for domain : " + domainName);
        }

        Map<String, String> attributes;
        try {
            attributes = getAllAttributes(domainName);
        } catch (CharonException e) {
            String errorMessage = String.format("Error while retrieving attributes for the domain %s.", domainName);
            throw new CharonException(errorMessage, e);
        }
        return getCondition(node, attributes);
    }

    /**
     * Get all the domain names related to user stores.
     *
     * @return A list of all the available domain names
     */
    private String[] getDomainNames() {

        String domainName;
        ArrayList<String> domainsOfUserStores = new ArrayList<>();
        UserStoreManager secondaryUserStore = carbonUM.getSecondaryUserStoreManager();
        while (secondaryUserStore != null) {
            domainName = secondaryUserStore.getRealmConfiguration().
                    getUserStoreProperty(UserCoreConstants.RealmConfig.PROPERTY_DOMAIN_NAME).toUpperCase();
            secondaryUserStore = secondaryUserStore.getSecondaryUserStoreManager();
            domainsOfUserStores.add(domainName);
        }
        // Sorting the secondary user stores to maintain an order fo domains so that pagination is consistent.
        Collections.sort(domainsOfUserStores);

        String primaryUSDomain = getPrimaryUserStoreDomain();

        // Append the primary domain name to the front of the domain list since the first iteration of multiple
        // domain filtering should happen for the primary user store.
        domainsOfUserStores.add(0, primaryUSDomain);
        return domainsOfUserStores.toArray(new String[0]);
    }

    /**
     * Method to filter users if the user store is not an instance of PaginatedUserStoreManager and
     * ENABLE_PAGINATED_USER_STORE is not enabled.
     *
     * @param node   Expression node
     * @param limit  Number of users required for counting
     * @param offset Starting user index for start counting
     * @return List of paginated set of users.
     * @throws NotImplementedException Not supported filter operation
     * @throws UserStoreException
     */
    private Set<org.wso2.carbon.user.core.common.User> filterUsersUsingLegacyAPIs(ExpressionNode node, int limit,
                                                                                  int offset, String domainName)
            throws NotImplementedException, CharonException {

        Set<org.wso2.carbon.user.core.common.User> users;

        // Set filter values.
        String attributeName = node.getAttributeValue();
        String filterOperation = node.getOperation();
        String attributeValue = node.getValue();

        attributeValue = getSearchAttribute(attributeName, filterOperation, attributeValue, FILTERING_DELIMITER);
        /*
        If there is a domain param in the request, append the domain with the domain separator in front of the new
        attribute value. If domain is specified in the attributeValue, do not need to append the tenant domain.
         */
        if (StringUtils.isNotEmpty(domainName) && StringUtils
                .containsNone(attributeValue, CarbonConstants.DOMAIN_SEPARATOR)) {
            attributeValue = domainName.toUpperCase() + CarbonConstants.DOMAIN_SEPARATOR + attributeValue;
        }
        try {
            if (SCIMConstants.UserSchemaConstants.GROUP_URI.equals(attributeName)) {
                List<String> roleNames = getRoleNames(attributeName, filterOperation, attributeValue);
                if (SCIMCommonUtils.isGroupBasedUserFilteringImprovementsEnabled()) {
                    users = getUserListOfGroups(roleNames);
                } else {
                    users = getUserListOfRoles(roleNames);
                }
            } else {
                // Get the user name of the user with this id.
                users = getUserNames(attributeName, filterOperation, attributeValue);
            }
        } catch (UserStoreException e) {
            String errorMessage = String.format("Error while filtering the users for filter with attribute name: %s ,"
                            + " filter operation: %s and attribute value: %s. ", attributeName, filterOperation,
                    attributeValue);
            if (isNotifyUserstoreStatusEnabled()) {
                throw resolveError(e, errorMessage + e.getMessage());
            } else {
                throw resolveError(e, errorMessage);
            }
        }

        users = paginateUsers(users, limit, offset);
        return users;
    }

    /**
     * Method to remove duplicate users and get the user details.
     *
     * @param userList          List of users retrieved.
     * @param totalUsers        Total number of results for the query.
     * @return Users list with populated attributes
     * @throws CharonException Error in retrieving user details
     */
    private UsersGetResponse getDetailedUsers(List<User> userList, int totalUsers)
            throws CharonException, BadRequestException {

        if (userList == null) {
            return new UsersGetResponse(0, Collections.emptyList());
        }
        return new UsersGetResponse(totalUsers, userList);
    }

    /**
     * This method support multi-attribute filters with paginated search for user(s).
     *
     * @param node               Filter condition tree.
     * @param requiredAttributes Required attributes.
     * @param offset             Starting index of the count.
     * @param limit              Number of required results (count).
     * @param sortBy             SortBy.
     * @param sortOrder          Sort order.
     * @param domainName         Domain that the filter should perform.
     * @return
     * @throws CharonException
     */
    private UsersGetResponse getMultiAttributeFilteredUsers(Node node, Map<String, Boolean> requiredAttributes,
                                                        int offset, int limit, String sortBy, String sortOrder,
                                                        String domainName) throws CharonException, BadRequestException {

        List<User> filteredUserDetails;

        int totalResults = 0;
        PaginatedUserResponse paginatedUserResult;

        // Handle pagination.
        if (limit > 0) {
            paginatedUserResult = getMultiAttributeFilteredUsersWithMaxLimit(node, offset, sortBy, sortOrder, domainName, limit,
                    true);
        } else {
            int maxLimit = getMaxLimit(domainName);
            paginatedUserResult = getMultiAttributeFilteredUsersWithMaxLimit(node, offset, sortBy, sortOrder,
                    domainName, maxLimit, false);
        }
        filteredUserDetails = getFilteredUserDetails(new LinkedHashSet<>(paginatedUserResult.getFilteredUsers()),
                requiredAttributes);

        int maxLimitForTotalResults = getMaxLimitForTotalResults(domainName);
        // Check that total user count matching the client query needs to be calculated.
        if (paginatedUserResult.getTotalResults() > 0) {
            /* If the total result is provided with the paginated user result, give the priority instead of calculating
                user total count. */
            totalResults = paginatedUserResult.getTotalResults();
            if (totalResults > maxLimitForTotalResults && SCIMCommonUtils.isConsiderMaxLimitForTotalResultEnabled()) {
                totalResults = maxLimitForTotalResults;
            }
        } else {
            totalResults = getTotalResults(node, domainName, totalResults, paginatedUserResult);
        }

        return getDetailedUsers(filteredUserDetails, totalResults);
    }

    /**
     * Method to get the total results for the multi-attribute filter.
     *
     * @param node                Filter condition tree.
     * @param domainName          Domain that the filter should perform.
     * @param totalResults        Current total results.
     * @param paginatedUserResult Paginated user result.
     * @return Total results for the multi-attribute filter.
     * @throws CharonException    Error while filtering.
     */
    private int getTotalResults(Node node, String domainName, int totalResults,
                                PaginatedUserResponse paginatedUserResult)
            throws CharonException, BadRequestException {

        if (isJDBCUserStore(domainName) || isAllConfiguredUserStoresJDBC() ||
                SCIMCommonUtils.isConsiderTotalRecordsForTotalResultOfLDAPEnabled()) {
            if (log.isDebugEnabled()) {
                log.debug("Getting total user count for multi-attribute filter from the user store for domain: "
                        + domainName);
            }
            // Get total users based on the filter query.
            totalResults +=
                    getMultiAttributeFilteredUsersCount(node, 1, domainName,
                            getMaxLimitForTotalResults(domainName));

        } else {
            if (log.isDebugEnabled()) {
                log.debug("Accumulating total user count from paginated user results for domain: " + domainName);
            }
            totalResults += paginatedUserResult.getFilteredUsers().size();
        }
        return totalResults;
    }

    private PaginatedUserResponse getMultiAttributeFilteredUsersWithMaxLimit(Node node, int offset,
                                                                                     String sortBy, String sortOrder,
                                                                                     String domainName, int maxLimit,
                                                                                     boolean paginationRequested)
            throws CharonException, BadRequestException {

        if (StringUtils.isNotEmpty(domainName)) {
            PaginatedUserResponse paginatedUserResult = getFilteredUsersFromMultiAttributeFiltering(node, offset,
                    maxLimit, sortBy, sortOrder, domainName, false);
            if (paginatedUserResult.getTotalResults() < 1) {
                if (log.isDebugEnabled()) {
                    log.debug("Total results not provided from the user store, calculating total results" +
                            " for domain: " + domainName);
                }
                paginatedUserResult.setTotalResults(getTotalResults(node, domainName, 0,
                        paginatedUserResult));
            }
            return paginatedUserResult;
        } else {
            PaginatedUserResponse combinedPaginatedUserResult = new PaginatedUserResponse();
            AbstractUserStoreManager tempCarbonUM = carbonUM;
            // If domain name are not given, then perform filtering on all available user stores.
            while (tempCarbonUM != null && checkIterateOverDomainRequired(maxLimit, combinedPaginatedUserResult)) {
                domainName = tempCarbonUM.getRealmConfiguration().getUserStoreProperty("DomainName");
                PaginatedUserResponse paginatedUserResult = getFilteredUsersFromMultiAttributeFiltering(node, offset,
                        maxLimit, sortBy, sortOrder, domainName, paginationRequested);
                // Accumulate the filtered users.
                combinedPaginatedUserResult.getFilteredUsers().addAll(paginatedUserResult.getFilteredUsers());

                if (paginatedUserResult.getTotalResults() > 0) {
                    // Accumulate the total user counts.
                    combinedPaginatedUserResult.setTotalResults(combinedPaginatedUserResult.getTotalResults() +
                            paginatedUserResult.getTotalResults());
                } else {
                    if (log.isDebugEnabled()) {
                        log.debug("Total results not provided from the user store, calculating total results" +
                                " for domain: " + domainName);
                    }
                    int totalResults = getTotalResults(node, domainName,
                            combinedPaginatedUserResult.getTotalResults(), paginatedUserResult);
                    combinedPaginatedUserResult.setTotalResults(totalResults);
                }

                // If secondary user store manager assigned to carbonUM then global variable carbonUM will contains the
                // secondary user store manager.
                tempCarbonUM = (AbstractUserStoreManager) tempCarbonUM.getSecondaryUserStoreManager();

                // Calculating new offset and limit parameters.
                int numberOfFilteredUsers = combinedPaginatedUserResult.getFilteredUsers().size();
                if (numberOfFilteredUsers == 0 && offset > 1) {
                    if (log.isDebugEnabled()) {
                        log.debug(String.format("Filter returned no results for original offset: %d.", offset));
                    }
                    offset = calculateOffsetForMultiAttributeFilter(node, offset, sortBy, sortOrder, domainName);
                } else {
                    // Returned usernames size > 0 implies there are users in that domain which is larger than
                    // the offset.
                    offset = 1;
                    maxLimit = calculateLimit(maxLimit, numberOfFilteredUsers);
                }
            }
            return combinedPaginatedUserResult;
        }
    }

    /**
     * Get maximum user limit to retrieve.
     *
     * @param domainName Name of the user store
     * @return Max user limit.
     */
    private int getMaxLimit(String domainName) {

        int givenMax = UserCoreConstants.MAX_USER_ROLE_LIST;
        if (StringUtils.isEmpty(domainName)) {
            domainName = getPrimaryUserStoreDomain();
            if (log.isDebugEnabled()) {
                log.debug("Primary user store DomainName picked as " + domainName);
            }
        }
        if (carbonUM.getSecondaryUserStoreManager(domainName).getRealmConfiguration()
                .getUserStoreProperty(UserCoreConstants.RealmConfig.PROPERTY_MAX_USER_LIST) != null) {
            givenMax = Integer.parseInt(carbonUM.getSecondaryUserStoreManager(domainName).getRealmConfiguration()
                    .getUserStoreProperty(UserCoreConstants.RealmConfig.PROPERTY_MAX_USER_LIST));
        }

        return givenMax;
    }

    /**
     * Generate condition tree for given filters.
     *
     * @param node       Filter condition tree.
     * @param attributes User attributes.
     * @return Validated filter condition tree.
     * @throws CharonException
     */
    private Condition getCondition(Node node, Map<String, String> attributes) throws CharonException {

        if (node instanceof ExpressionNode) {
            String operation = ((ExpressionNode) node).getOperation();
            String attributeName = ((ExpressionNode) node).getAttributeValue();
            String attributeValue = ((ExpressionNode) node).getValue();

            try {
                /* If primary login identifier feature is enabled, the username uri should be replaced with
                appropriate scim attribute of the primary login identifier claim. */
                if (SCIMConstants.UserSchemaConstants.USER_NAME_URI.equals(attributeName) &&
                        isLoginIdentifiersEnabled() && StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim())) {
                    attributeName = getScimUriForPrimaryLoginIdentifier(node);
                }
            } catch (org.wso2.carbon.user.core.UserStoreException e) {
                throw new CharonException("Error in retrieving scim to local mappings.", e);
            }

            String conditionOperation;
            String conditionAttributeName;

            if (SCIMCommonConstants.EQ.equals(operation)) {
                conditionOperation = ExpressionOperation.EQ.toString();
            } else if (SCIMCommonConstants.SW.equals(operation)) {
                conditionOperation = ExpressionOperation.SW.toString();
            } else if (SCIMCommonConstants.EW.equals(operation)) {
                conditionOperation = ExpressionOperation.EW.toString();
            } else if (SCIMCommonConstants.CO.equals(operation)) {
                conditionOperation = ExpressionOperation.CO.toString();
            } else if (SCIMCommonConstants.GE.equals(operation)) {
                conditionOperation = ExpressionOperation.GE.toString();
            } else if (SCIMCommonConstants.LE.equals(operation)) {
                conditionOperation = ExpressionOperation.LE.toString();
            } else if (SCIMCommonConstants.NE.equals(operation)) {
                conditionOperation = ExpressionOperation.NE.toString();
            } else {
                conditionOperation = operation;
            }

            if (SCIMConstants.UserSchemaConstants.GROUP_URI.equals(attributeName)) {
                conditionAttributeName = ExpressionAttribute.ROLE.toString();
            } else if (SCIMConstants.UserSchemaConstants.USER_NAME_URI.equals(attributeName)) {
                conditionAttributeName = ExpressionAttribute.USERNAME.toString();
            } else if (attributes != null && attributes.get(attributeName) != null) {
                conditionAttributeName = attributes.get(attributeName);
            } else {
                throw new CharonException("Unsupported attribute: " + attributeName);
            }
            return new ExpressionCondition(conditionOperation, conditionAttributeName, attributeValue);
        } else if (node instanceof OperationNode) {
            Condition leftCondition = getCondition(node.getLeftNode(), attributes);
            Condition rightCondition = getCondition(node.getRightNode(), attributes);
            String operation = ((OperationNode) node).getOperation();
            if (OperationalOperation.AND.toString().equalsIgnoreCase(operation)) {
                return new OperationalCondition(OperationalOperation.AND.toString(), leftCondition, rightCondition);
            } else {
                throw new CharonException("Unsupported Operation: " + operation);
            }
        } else {
            throw new CharonException("Unsupported Operation");
        }
    }

    /**
     * Get all attributes for given domain.
     *
     * @param domainName Domain name.
     * @return All attributes of user.
     * @throws CharonException
     */
    private Map<String, String> getAllAttributes(String domainName) throws CharonException {

        Map<String, String> attributes = new HashMap<>();

        if (claimMetadataManagementService != null) {
            attributes.putAll(getMappedAttributes(SCIMCommonConstants.SCIM_CORE_CLAIM_DIALECT, domainName));
            attributes.putAll(getMappedAttributes(SCIMCommonConstants.SCIM_USER_CLAIM_DIALECT, domainName));

            if (SCIMUserSchemaExtensionBuilder.getInstance().getExtensionSchema() != null) {
                String extensionURI = SCIMUserSchemaExtensionBuilder.getInstance().getExtensionSchema().getURI();
                attributes.putAll(getMappedAttributes(extensionURI, domainName));
            }
            if (SCIMSystemSchemaExtensionBuilder.getInstance().getExtensionSchema() != null) {
                String extensionURI = SCIMSystemSchemaExtensionBuilder.getInstance().getExtensionSchema().getURI();
                attributes.putAll(getMappedAttributes(extensionURI, domainName));
            }
            attributes.putAll(getMappedAttributes(getCustomSchemaURI(), domainName));
            // If SCIM agent flow is enabled, add the SCIM agent dialect.
            if (Boolean.TRUE.equals(SCIMCommonUtils.getThreadLocalIsSCIMAgentFlow())) {
                attributes.putAll(getMappedAttributes(SCIMCommonConstants.SCIM_AGENT_CLAIM_DIALECT, domainName));
            }
        } else {
            try {
                ClaimMapping[] userClaims;
                ClaimMapping[] coreClaims;
                ClaimMapping[] extensionClaims = null;
                ClaimMapping[] systemClaims = null;
                ClaimMapping[] customClaims = null;

                coreClaims = carbonClaimManager.getAllClaimMappings(SCIMCommonConstants.SCIM_CORE_CLAIM_DIALECT);
                userClaims = carbonClaimManager.getAllClaimMappings(SCIMCommonConstants.SCIM_USER_CLAIM_DIALECT);
                if (SCIMUserSchemaExtensionBuilder.getInstance().getExtensionSchema() != null) {
                    extensionClaims = carbonClaimManager.getAllClaimMappings(
                            SCIMUserSchemaExtensionBuilder.getInstance().getExtensionSchema().getURI());
                }
                if (SCIMSystemSchemaExtensionBuilder.getInstance().getExtensionSchema() != null) {
                    systemClaims = carbonClaimManager.getAllClaimMappings(
                            SCIMSystemSchemaExtensionBuilder.getInstance().getExtensionSchema().getURI());
                }

                customClaims = carbonClaimManager.getAllClaimMappings(getCustomSchemaURI());
                for (ClaimMapping claim : coreClaims) {
                    attributes.put(claim.getClaim().getClaimUri(), claim.getMappedAttribute(domainName));
                }
                for (ClaimMapping claim : userClaims) {
                    attributes.put(claim.getClaim().getClaimUri(), claim.getMappedAttribute(domainName));
                }
                if (extensionClaims != null) {
                    for (ClaimMapping claim : extensionClaims) {
                        attributes.put(claim.getClaim().getClaimUri(), claim.getMappedAttribute(domainName));
                    }
                }
                if (systemClaims != null) {
                    for (ClaimMapping claim : systemClaims) {
                        attributes.put(claim.getClaim().getClaimUri(), claim.getMappedAttribute(domainName));
                    }
                }
                if (ArrayUtils.isNotEmpty(customClaims)) {
                    for (ClaimMapping claim : customClaims) {
                        attributes.put(claim.getClaim().getClaimUri(), claim.getMappedAttribute(domainName));
                    }
                }
                // If SCIM agent flow is enabled, add the SCIM agent dialect.
                if (Boolean.TRUE.equals(SCIMCommonUtils.getThreadLocalIsSCIMAgentFlow())) {
                    ClaimMapping[] agentClaims = carbonClaimManager.
                            getAllClaimMappings(SCIMCommonConstants.SCIM_AGENT_CLAIM_DIALECT);
                    for (ClaimMapping claim : agentClaims) {
                        attributes.put(claim.getClaim().getClaimUri(), claim.getMappedAttribute(domainName));
                    }
                }
            } catch (UserStoreException e) {
                throw resolveError(e, "Error in filtering users by multi attributes ");
            }
        }
        return attributes;

    }

    /**
     * Get mapped attribute assigned to the specified domain for each claim in the specified external claim dialect.
     *
     * @param extClaimDialectName
     * @param domainName
     * @return
     * @throws ClaimMetadataException
     */
    private Map<String, String> getMappedAttributes(String extClaimDialectName, String domainName)
            throws CharonException {

        Map<String, String> attributes = new HashMap<>();
        Map<ExternalClaim, LocalClaim> externalClaimLocalClaimMap = getMappedLocalClaimsForDialect(extClaimDialectName,
                tenantDomain);

        if (externalClaimLocalClaimMap != null) {
            for (Map.Entry<ExternalClaim, LocalClaim> entry : externalClaimLocalClaimMap.entrySet()) {

                ExternalClaim externalClaim = entry.getKey();
                LocalClaim mappedLocalClaim = entry.getValue();

                String mappedAttribute = mappedLocalClaim.getMappedAttribute(domainName);
                if (StringUtils.isEmpty(mappedAttribute)) {
                    mappedAttribute =
                            mappedLocalClaim.getMappedAttribute(UserCoreConstants.PRIMARY_DEFAULT_DOMAIN_NAME);
                }
                attributes.put(externalClaim.getClaimURI(), mappedAttribute);
            }
        }

        return attributes;
    }

    /**
     * Perform multi attribute filtering.
     *
     * @param node       Filter condition tree.
     * @param offset     Starting index of the count.
     * @param limit      Number of required results (count).
     * @param sortBy     SortBy.
     * @param sortOrder  Sort order.
     * @param domainName Domain that the filter should perform.
     * @return
     * @throws CharonException
     */
    private PaginatedUserResponse getFilteredUsersFromMultiAttributeFiltering(Node node, int offset, int limit,
                                                                              String sortBy, String sortOrder,
                                                                              String domainName,
                                                                              Boolean paginationRequested)
            throws CharonException, BadRequestException {

        Set<org.wso2.carbon.user.core.common.User> coreUsers;

        try {
            if (StringUtils.isEmpty(domainName)) {
                domainName = getPrimaryUserStoreDomain();
                if (log.isDebugEnabled()) {
                    log.debug("Primary user store DomainName picked as " + domainName);
                }
            }
            Map<String, String> attributes = getAllAttributes(domainName);
            if (log.isDebugEnabled()) {
                log.debug("Invoking the do get user list for domain: " + domainName);
            }
            if (removeDuplicateUsersInUsersResponseEnabled) {
                coreUsers = new TreeSet<>(Comparator
                        .comparing(org.wso2.carbon.user.core.common.User::getFullQualifiedUsername));
            } else {
                coreUsers = new LinkedHashSet<>();
            }
            Condition condition = getCondition(node, attributes);
            if (paginationRequested) {
                checkForPaginationSupport(condition);
            }
            PaginatedUserResponse paginatedUserResult = carbonUM.getPaginatedUserListWithID(condition, domainName,
                    UserCoreConstants.DEFAULT_PROFILE, limit, offset, sortBy, sortOrder);

            // Remove duplicates.
            coreUsers.addAll(paginatedUserResult.getFilteredUsers());
            paginatedUserResult.setFilteredUsers(new ArrayList<>(coreUsers));
            return paginatedUserResult;
        } catch (UserStoreException e) {
            throw resolveError(e, "Error in filtering users by multi attributes in domain: " + domainName);
        }
    }

    /**
     * Extract filter expressions form the condition as a list.
     *
     * @param condition            condition.
     * @param expressionConditions list of expression conditions.
     */
    private void getExpressionConditions(Condition condition, List<ExpressionCondition> expressionConditions) {

        if (condition instanceof ExpressionCondition) {
            ExpressionCondition expressionCondition = (ExpressionCondition) condition;
            if (isConditionExist(expressionCondition)) {
                expressionConditions.add(expressionCondition);
            }
        } else if (condition instanceof OperationalCondition) {
            Condition leftCondition = ((OperationalCondition) condition).getLeftCondition();
            getExpressionConditions(leftCondition, expressionConditions);
            Condition rightCondition = ((OperationalCondition) condition).getRightCondition();
            getExpressionConditions(rightCondition, expressionConditions);
        }
    }

    private boolean isConditionExist(ExpressionCondition expressionCondition) {

        if (StringUtils.isNotEmpty(expressionCondition.getAttributeName()) ||
                StringUtils.isNotEmpty(expressionCondition.getAttributeValue()) ||
                StringUtils.isNotEmpty(expressionCondition.getOperation())) {
            return true;
        }
        return false;
    }

    /**
     * Check whether the pagination support is enabled for filter requests that have both identity and default claims.
     *
     * @param condition Condition object.
     * @return true if contains identity claims, false otherwise.
     */
    private void checkForPaginationSupport(Condition condition) throws UserStoreException, BadRequestException {

        List<ExpressionCondition> expressionConditions = new ArrayList<>();
        getExpressionConditions(condition, expressionConditions);
        Boolean hasBothIdentityClaimAndDefaultClaims =
                hasBothIdentityClaimAndDefaultClaims(expressionConditions);
        Boolean paginationEnabled = Boolean.parseBoolean(
                IdentityUtil.getProperty(SCIMCommonConstants.SCIM2_COMPLEX_MULTI_ATTRIBUTE_FILTERING_ENABLED));
        if (hasBothIdentityClaimAndDefaultClaims && !paginationEnabled) {
            String errorMessage =
                    "Pagination support is not enabled for multi attribute filtering with both identity claims and default claims";
            throw new BadRequestException(errorMessage);
        }
    }

    /**
     * Check whether the filter has both identity and default claims.
     *
     * @param expressionConditions List of expression conditions.
     */
    private Boolean hasBothIdentityClaimAndDefaultClaims(List<ExpressionCondition> expressionConditions)
            throws org.wso2.carbon.user.core.UserStoreException {

        int identityClaimsCount = 0;
        try {
            List<LocalClaim> claimMapping1 = claimMetadataManagementService.getLocalClaims(tenantDomain);
            for (ExpressionCondition expressionCondition : expressionConditions) {
                List<LocalClaim> mappedClaim =
                        claimMapping1.stream()
                                .filter(mapping -> Objects.equals(
                                        mapping.getMappedAttributes().get(0).getAttributeName(),
                                        expressionCondition.getAttributeName())).collect(Collectors.toList());
                //Obtaining relevant URI for the mapped attribute.
                if (mappedClaim.size() == 1) {
                    String tempClaimURI = mappedClaim.get(0).getClaimURI();
                    //Check if the claimURI are of type 'identity claims'.
                    if (tempClaimURI.contains(IDENTITY_CLAIM_URI)) {
                        identityClaimsCount += 1;
                    }
                }
            }
        } catch (ClaimMetadataException e) {
            throw new org.wso2.carbon.user.core.UserStoreException(
                    "Error occurred while checking the existence of identity claim filters from the expression nodes.",
                    e);
        }
        if (identityClaimsCount > 0 && expressionConditions.size() != identityClaimsCount) {
            return true;
        }
        return false;
    }

    /**
     * Get required claim details for filtered user.
     *
     * @param users
     * @param requiredAttributes
     * @return
     * @throws CharonException
     */
    private List<User> getFilteredUserDetails(Set<org.wso2.carbon.user.core.common.User> users,
                                                Map<String, Boolean> requiredAttributes)
            throws CharonException, BadRequestException {

        List<User> filteredUsers = new ArrayList<>();

        if (users == null || users.size() == 0) {
            if (log.isDebugEnabled()) {
                log.debug("Users for this filter does not exist in the system.");
            }
            return filteredUsers;
        } else {
            try {
                Map<String, String> scimToLocalClaimsMap = SCIMCommonUtils.getSCIMtoLocalMappings();
                List<String> requiredClaims = getOnlyRequiredClaims(scimToLocalClaimsMap.keySet(), requiredAttributes);
                List<String> requiredClaimsInLocalDialect;
                if (MapUtils.isNotEmpty(scimToLocalClaimsMap)) {
                    scimToLocalClaimsMap.keySet().retainAll(requiredClaims);
                    requiredClaimsInLocalDialect = new ArrayList<>(scimToLocalClaimsMap.values());
                } else {
                    if (log.isDebugEnabled()) {
                        log.debug("SCIM to Local Claim mappings list is empty.");
                    }
                    requiredClaimsInLocalDialect = new ArrayList<>();
                }

                Set<User> scimUsers;
                if (isPaginatedUserStoreAvailable()) {
                    if (carbonUM instanceof PaginatedUserStoreManager) {
                        scimUsers = this.getSCIMUsers(users, requiredClaimsInLocalDialect, scimToLocalClaimsMap,
                                requiredAttributes);
                        filteredUsers.addAll(scimUsers);
                    } else {
                        addSCIMUsers(filteredUsers, users, requiredClaimsInLocalDialect, scimToLocalClaimsMap);
                    }
                } else {
                    addSCIMUsers(filteredUsers, users, requiredClaimsInLocalDialect, scimToLocalClaimsMap);
                }
            } catch (UserStoreException e) {
                throw resolveError(e, "Error in retrieve user details. ");
            }
        }
        return filteredUsers;
    }

    private void addSCIMUsers(List<User> filteredUsers, Set<org.wso2.carbon.user.core.common.User> users,
                              List<String> requiredClaims,
                              Map<String, String> scimToLocalClaimsMap)
            throws CharonException, BadRequestException {

        User scimUser;
        for (org.wso2.carbon.user.core.common.User user : users) {

            if (CarbonConstants.REGISTRY_ANONNYMOUS_USERNAME.equals(user.getUsername())) {
                continue;
            }

            String userStoreDomainName = user.getUserStoreDomain();
            if (isSCIMEnabled(userStoreDomainName)) {
                if (log.isDebugEnabled()) {
                    log.debug("SCIM is enabled for the user-store domain : " + userStoreDomainName + ". " +
                            "Including user : " + user.getUsername() + " in the response.");
                }

                scimUser = this.getSCIMUser(user, requiredClaims, scimToLocalClaimsMap, null);
                //if SCIM-ID is not present in the attributes, skip
                if (scimUser != null && StringUtils.isBlank(scimUser.getId())) {
                    continue;
                }
                filteredUsers.add(scimUser);
            } else {
                if (log.isDebugEnabled()) {
                    log.debug("SCIM is disabled for the user-store domain : " + userStoreDomainName + ". " +
                            "Hence user : " + user.getUsername() + " in this domain is excluded in the response.");
                }
            }
        }
    }

    @Override
    public User getMe(String userId,
                      Map<String, Boolean> requiredAttributes) throws CharonException, NotFoundException {

        if (log.isDebugEnabled()) {
            log.debug("Getting user: " + userId);
        }

        User scimUser;

        try {
            //get Claims related to SCIM claim dialect
            Map<String, String> scimToLocalClaimsMap = SCIMCommonUtils.getSCIMtoLocalMappings();
            List<String> requiredClaims = getOnlyRequiredClaims(scimToLocalClaimsMap.keySet(), requiredAttributes);
            List<String> requiredClaimsInLocalDialect;
            if (MapUtils.isNotEmpty(scimToLocalClaimsMap)) {
                scimToLocalClaimsMap.keySet().retainAll(requiredClaims);
                requiredClaimsInLocalDialect = new ArrayList<>(scimToLocalClaimsMap.values());
            } else {
                if (log.isDebugEnabled()) {
                    log.debug("SCIM to Local Claim mappings list is empty.");
                }
                requiredClaimsInLocalDialect = new ArrayList<>();
            }

            userId = resolveSharedUserId(userId);
            org.wso2.carbon.user.core.common.User coreUser = carbonUM.getUser(userId, null);

            // We assume (since id is unique per user) only one user exists for a given id.
            scimUser = this.getSCIMUser(coreUser, requiredClaimsInLocalDialect, scimToLocalClaimsMap, null);

            if (scimUser == null) {
                if (log.isDebugEnabled()) {
                    log.debug("User with user id : " + userId + " does not exist in the system.");
                }
                throw new NotFoundException("No such user exist");
            } else {
                // Set the schemas of the scim user.
                scimUser.setSchemas(this);
                if (log.isDebugEnabled()) {
                    log.debug("User: " + scimUser.getUserName() + " is retrieved through SCIM.");
                }
                return scimUser;
            }
        } catch (UserStoreException e) {
            throw resolveError(e, "Error from getting the authenticated user");
        } catch (BadRequestException | NotImplementedException e) {
            throw new CharonException("Error from getting the authenticated user");
        } catch (OrganizationManagementException e) {
            throw new CharonException("Error while resolving the shared user association.", e);
        }
    }

    /**
     * Resolve the shared user ID if the user is shared to the accessing organization.
     *
     * @param userId ID of the user.
     * @return Shared user ID.
     * @throws OrganizationManagementException If an error occurs while resolving user association.
     */
    private String resolveSharedUserId(String userId) throws OrganizationManagementException {

        if (!OrganizationManagementUtil.isOrganization(
                PrivilegedCarbonContext.getThreadLocalCarbonContext().getTenantDomain())) {
            return userId;
        }

        OrganizationUserSharingService organizationUserSharingService =
                SCIMCommonComponentHolder.getOrganizationUserSharingService();
        OrganizationManager organizationManager = SCIMCommonComponentHolder.getOrganizationManager();
        String accessingOrgId = organizationManager.resolveOrganizationId(
                PrivilegedCarbonContext.getThreadLocalCarbonContext().getTenantDomain());
        UserAssociation userAssociation = organizationUserSharingService.getUserAssociationOfAssociatedUserByOrgId(
                userId, accessingOrgId);
        if (userAssociation != null) {
            return userAssociation.getUserId();
        }
        return userId;
    }

    @Override
    public User createMe(User user, Map<String, Boolean> requiredAttributes)
            throws CharonException, ConflictException, BadRequestException, ForbiddenException {

        return createUser(user, requiredAttributes);
    }

    @Override
    public void deleteMe(String userId) throws NotFoundException, CharonException, BadRequestException,
            NotImplementedException, ForbiddenException {

        deleteUser(userId);
    }

    @Override
    public User updateMe(User user, Map<String, Boolean> requiredAttributes)
            throws NotImplementedException, CharonException, BadRequestException, ForbiddenException,
            ConflictException {

        // If user password is updated, validate if allowed.
        if (user.getPassword() != null) {
            blockScim2MePasswordUpdateIfRequired();
        }

        return updateUser(user, requiredAttributes);
    }

    @Override
    public Group createGroup(Group group, Map<String, Boolean> requiredAttributes)
            throws CharonException, ConflictException, BadRequestException, ForbiddenException {

        if (log.isDebugEnabled()) {
            log.debug("Creating group: " + group.getDisplayName());
        }
        try {
            validateOperationScopes(BULK_CREATE_GROUP_OP);
            // Modify display name if no domain is specified, in order to support multiple user store feature.
            String originalName = group.getDisplayName();
            String roleNameWithDomain;
            String domainName;
            try {
                if (getUserStoreDomainFromSP() != null) {
                    domainName = getUserStoreDomainFromSP();
                } else if (originalName.indexOf(CarbonConstants.DOMAIN_SEPARATOR) > 0) {
                    domainName = IdentityUtil.extractDomainFromName(originalName);
                } else {
                    domainName = UserCoreConstants.PRIMARY_DEFAULT_DOMAIN_NAME;
                }
                // Append the relevant domain name to the group.
                roleNameWithDomain = SCIMCommonUtils.getGroupNameWithDomain(
                        IdentityUtil.addDomainToName(UserCoreUtil.removeDomainFromName(originalName), domainName));
            } catch (IdentityApplicationManagementException e) {
                throw new CharonException("Error retrieving User Store name. ", e);
            }

            if (!isInternalOrApplicationGroup(domainName) && StringUtils.isNotBlank(domainName) && !isSCIMEnabled
                    (domainName)) {
                CharonException charonException = new CharonException();
                charonException.setDetail("Cannot create group through in userstore. SCIM is not " +
                        "enabled for user store: " + domainName);
                charonException.setStatus(HttpStatus.SC_BAD_REQUEST);
                throw charonException;
            }
            group.setDisplayName(roleNameWithDomain);
            // Check if the group already exists.
            if (carbonUM.isExistingRole(group.getDisplayName(), false)) {
                String error = "Group with name: " + group.getDisplayName() + " already exists in the system.";
                throw new ConflictException(error);
            }

            // Set thread local property to signal the downstream SCIMUserOperationListener about the
            // provisioning route.
            SCIMCommonUtils.setThreadLocalIsManagedThroughSCIMEP(true);

            // If members are sent when creating the group, check whether users already exist in the user store.
            List<Object> userIds = group.getMembers();
            List<String> userDisplayNames = group.getMembersWithDisplayName();
            List<String> members = new ArrayList<>();
            if (isNotEmpty(userIds)) {
                for (Object userId : userIds) {
                    String userIdLocalClaim = SCIMCommonUtils.getSCIMtoLocalMappings().get(SCIMConstants
                            .CommonSchemaConstants.ID_URI);
                    org.wso2.carbon.user.core.common.User coreUser = null;
                    if (StringUtils.isNotBlank(userIdLocalClaim)) {
                        coreUser = carbonUM.getUserWithID((String) userId, null, UserCoreConstants.DEFAULT_PROFILE);
                    }
                    if (coreUser == null) {
                        String error = "User: " + userId + " doesn't exist in the user store. " +
                                "Hence, can not create the group: " + group.getDisplayName();
                        throw new IdentitySCIMException(error);
                    } else if (coreUser.getUsername().indexOf(UserCoreConstants.DOMAIN_SEPARATOR) > 0 &&
                            !StringUtils.containsIgnoreCase(coreUser.getUsername(), domainName)) {
                        String error = "User: " + userId + " doesn't exist in the same user store. " +
                                "Hence, can not create the group: " + group.getDisplayName();
                        throw new IdentitySCIMException(error);
                    } else {
                        members.add(coreUser.getUserID());
                        if (isNotEmpty(userDisplayNames)) {
                            boolean userContains = false;
                            for (String user : userDisplayNames) {
                                user = user.indexOf(UserCoreConstants.DOMAIN_SEPARATOR) > 0
                                        ? user.split(UserCoreConstants.DOMAIN_SEPARATOR)[1]
                                        : user;
                                if (isUserContains(coreUser, user)) {
                                    userContains = true;
                                    break;
                                }
                            }
                            if (!userContains) {
                                throw new IdentitySCIMException("Given SCIM user Id and name does not match..");
                            }
                        }
                    }
                }
            }
            // From SCIM we only need to generate the role name. Other attributes are handled by the user core.
            org.wso2.carbon.user.core.common.Group createdGroup =
                    carbonUM.addGroup(roleNameWithDomain, members, null);
            group = buildGroup(createdGroup);
            if (log.isDebugEnabled()) {
                log.debug("Group: " + group.getDisplayName() + " is created through SCIM.");
            }
        } catch (UserStoreException e) {
            try {
                SCIMGroupHandler scimGroupHandler = new SCIMGroupHandler(carbonUM.getTenantId());
                scimGroupHandler.deleteGroupAttributes(group.getDisplayName());
            } catch (UserStoreException | IdentitySCIMException ex) {
                throw resolveError(e, "Error occurred while doing rollback operation of the SCIM " +
                        "table entry for role: " + group.getDisplayName());
            }
            handleErrorsOnRoleNamePolicy(e);
            throw resolveError(e, "Error occurred while adding role : " + group.getDisplayName());
        } catch (IdentitySCIMException | BadRequestException e) {
            String error = "One or more group members do not exist in the same user store. " +
                    "Hence, can not create the group: " + group.getDisplayName();
            if (log.isDebugEnabled()) {
                log.debug(error, e);
            }
            throw new BadRequestException(error, ResponseCodeConstants.INVALID_VALUE);
        } catch (org.wso2.carbon.identity.authorization.common.exception.ForbiddenException e) {
            throw new ForbiddenException("User does not have permission to create group: " + group.getDisplayName(),
                    e.getMessage());
        }
        return group;
    }

    @Override
    public Group getGroup(String id, Map<String, Boolean> requiredAttributes) throws CharonException {

        if (log.isDebugEnabled()) {
            log.debug("Retrieving group with id: " + id);
        }
        Group group;
        try {
            group = doGetGroupWithGroupId(id, !isMemberAttributeRequired(requiredAttributes),
                    !isRoleAttributeRequired(requiredAttributes));
            if (group == null) {
                // Returning null will send a resource not found error to client by Charon.
                return null;
            }
            group.setSchemas();
            return group;
        } catch (UserStoreException e) {
            String errorMsg = "Error in retrieving group: " + id;
            throw resolveError(e, errorMsg);
        } catch (IdentitySCIMException e) {
            String errorMsg = "Error in retrieving SCIM Group information from database";
            log.error(errorMsg, e);
            throw new CharonException(errorMsg, e);
        } catch (CharonException | BadRequestException e) {
            throw new CharonException("Error in retrieving the group", e);
        }
    }

    private boolean isGroupsAttributeRequired(Map<String, Boolean> requiredAttributes) {

        if (MapUtils.isEmpty(requiredAttributes)) {
            return true;
        }
        for (String attribute : requiredAttributes.keySet()) {
            if (attribute.startsWith(SCIMConstants.UserSchemaConstants.GROUP_URI)) {
                return true;
            }
        }
        return false;
    }

    private boolean isMemberAttributeRequired(Map<String, Boolean> requiredAttributes) {

        if (MapUtils.isEmpty(requiredAttributes)) {
            return true;
        }
        for (String attribute : requiredAttributes.keySet()) {
            if (attribute.startsWith(SCIMConstants.GroupSchemaConstants.MEMBERS_URI)) {
                return true;
            }
        }
        return false;
    }

    private boolean isRoleAttributeRequired(Map<String, Boolean> requiredAttributes) {

        if (MapUtils.isEmpty(requiredAttributes)) {
            return true;
        }
        for (String attribute : requiredAttributes.keySet()) {
            if (attribute.startsWith(SCIMConstants.GroupSchemaConstants.ROLES_URI)) {
                return true;
            }
        }
        return false;
    }

    @Override
    public void deleteGroup(String groupId)
            throws NotFoundException, CharonException, BadRequestException, ForbiddenException {

        if (log.isDebugEnabled()) {
            log.debug("Deleting group: " + groupId);
        }
        try {
            validateOperationScopes(BULK_DELETE_GROUP_OP);
            // Set thread local property to signal the downstream SCIMUserOperationListener
            // about the provisioning route.
            SCIMCommonUtils.setThreadLocalIsManagedThroughSCIMEP(true);

            // Get group name by id.
            String groupName = carbonUM.getGroupNameByGroupId(groupId);
            if (groupName != null) {
                String userStoreDomainFromSP;
                try {
                    userStoreDomainFromSP = getUserStoreDomainFromSP();
                } catch (IdentityApplicationManagementException e) {
                    throw new CharonException("Error retrieving User Store name. ", e);
                }
                if (userStoreDomainFromSP != null &&
                        !(userStoreDomainFromSP.equalsIgnoreCase(IdentityUtil.extractDomainFromName(groupName)))) {
                    throw new CharonException("Group :" + groupName + "is not belong to user store " +
                            userStoreDomainFromSP + "Hence group updating fail");
                }
                String userStoreDomainName = IdentityUtil.extractDomainFromName(groupName);
                if (!isInternalOrApplicationGroup(userStoreDomainName) && StringUtils.isNotBlank(userStoreDomainName) &&
                        !isSCIMEnabled(userStoreDomainName)) {
                    throw new CharonException("Cannot delete group: " + groupName + " through scim from user store: " +
                            userStoreDomainName + ". SCIM is not enabled for user store: " + userStoreDomainName);
                }
                // Delete group in carbon UM.
                carbonUM.deleteGroup(groupId);
                carbonUM.removeGroupRoleMappingByGroupName(groupName);
                // We do not update Identity_SCIM DB here since it is updated in SCIMUserOperationListener's methods.
                if (log.isDebugEnabled()) {
                    log.debug("Group: " + groupName + " is deleted through SCIM.");
                }
            } else {
                if (log.isDebugEnabled()) {
                    log.debug("Group with SCIM id: " + groupId + " doesn't exist in the system.");
                }
                throw new NotFoundException();
            }
        } catch (UserStoreException e) {
            throw resolveError(e, "Error occurred while deleting group " + groupId);
        } catch (org.wso2.carbon.identity.authorization.common.exception.ForbiddenException e) {
            throw new ForbiddenException("User does not have permission to delete group: " + groupId,
                    e.getMessage());
        }
    }

    @Override
    public GroupsGetResponse listGroupsWithGET(Node rootNode, int startIndex, int count, String sortBy, String sortOrder,
                                          String domainName, Map<String, Boolean> requiredAttributes)
            throws CharonException, NotImplementedException, BadRequestException {

        // If the startIndex less than 1 should be interpreted as 1 according to the SCIM2 specification.
        startIndex = (startIndex < 1 ? 1 : startIndex);
        if (sortBy != null || sortOrder != null) {
            throw new NotImplementedException("Sorting is not supported");
        } else if (rootNode != null) {
            return filterGroups(rootNode, startIndex, count, sortBy, sortOrder, domainName, requiredAttributes);
        } else {
            return listGroups(startIndex, count, sortBy, sortOrder, domainName, requiredAttributes);
        }
    }

    @Override
    public GroupsGetResponse listGroupsWithGET(Node rootNode, Integer startIndex, Integer count, String sortBy,
                                          String sortOrder, String domainName, Map<String, Boolean> requiredAttributes)
            throws CharonException, NotImplementedException, BadRequestException {

        // Validate NULL value for startIndex.
        startIndex = handleStartIndexEqualsNULL(startIndex);
        if (sortBy != null || sortOrder != null) {
            throw new NotImplementedException("Sorting is not supported");
        } else if (count != null && count == 0) {
            return new GroupsGetResponse(0, Collections.emptyList());
        } else if (rootNode != null) {
            return filterGroups(rootNode, startIndex, count, sortBy, sortOrder, domainName, requiredAttributes);
        } else {
            return listGroups(startIndex, count, sortBy, sortOrder, domainName, requiredAttributes);
        }
    }

    /**
     * Method to interpret startIndex as 1 when the startIndex equals to NULL in the request.
     *
     * @param startIndex StartIndex in the request.
     * @return Updated startIndex
     */
    private int handleStartIndexEqualsNULL(Integer startIndex) {

        if (startIndex == null) {
            if (log.isDebugEnabled()) {
                log.debug("NULL value for startIndex argument interpreted as 1");
            }
            return 1;
        }
        return startIndex;
    }

    /**
     * List all the groups.
     *
     * @param startIndex         Start index in the request.
     * @param count              Limit in the request.
     * @param sortBy             SortBy
     * @param sortOrder          Sorting order
     * @param domainName         Domain Name
     * @param requiredAttributes Required attributes
     * @return List of groups.
     * @throws CharonException If an error occurred.
     * @throws BadRequestException If an error occurred.
     */
    private GroupsGetResponse listGroups(int startIndex, Integer count, String sortBy, String sortOrder, String domainName,
                                         Map<String, Boolean> requiredAttributes) throws CharonException,
            BadRequestException {

        GroupsGetResponse groupsResponse = new GroupsGetResponse(0, Collections.emptyList());
        List<Group> groupList = new ArrayList<>();
        int totalGroupCount;
        try {
            String pagedFilter = resolvePagedGroupNameFilter(domainName, SCIMCommonConstants.ANY);
            GroupNamePage pagedGroups = listPagedGroupNames(pagedFilter, domainName, startIndex, count);
            Integer pagedGroupCount = countPagedGroupNames(pagedFilter, domainName, startIndex, pagedGroups);
            Set<String> groupNames;
            if (pagedGroupCount != null) {
                groupNames = pagedGroups.names;
                totalGroupCount = pagedGroupCount;
            } else if (pagedGroups != null) {
                // The store pages its roles but cannot count them (LDAP).
                groupNames = pagedGroups.names;
                totalGroupCount = resolveUncountedPageTotal(domainName, null, startIndex, pagedGroups);
            } else {
                groupNames = listLegacyGroupNames(domainName);

                totalGroupCount = groupNames.size();
                // Adjust startIndex and endIndex to ensure they are within bounds
                startIndex = Math.max(0, Math.min(startIndex - 1, totalGroupCount));
                int endIndex = (count == null) ? totalGroupCount : Math.min(startIndex + count, totalGroupCount);

                groupNames = groupNames.stream()
                        .skip(startIndex)
                        .limit(endIndex - startIndex)
                        .collect(Collectors.toCollection(LinkedHashSet::new));
            }

            for (String groupName : groupNames) {
                String userStoreDomainName = IdentityUtil.extractDomainFromName(groupName);
                if (isInternalOrApplicationGroup(userStoreDomainName) || isSCIMEnabled(userStoreDomainName)) {
                    if (log.isDebugEnabled()) {
                        log.debug(String.format("SCIM is enabled for the user-store domain: %s. Including group with " +
                                "name: %s in the response.", userStoreDomainName, groupName));
                    }
                    Group group = doGetGroup(groupName, !isMemberAttributeRequired(requiredAttributes),
                            !isRoleAttributeRequired(requiredAttributes));
                    if (group.getId() != null) {
                        groupList.add(group);
                    }
                } else {
                    if (log.isDebugEnabled()) {
                        log.debug(String.format("SCIM is disabled for the user-store domain: %s. Hence "
                                + "group with name: %s is excluded in the response.", userStoreDomainName, groupName));
                    }
                }
            }
        } catch (UserStoreClientException e) {
            String errorMessage = String.format("Error in obtaining role names from user store. %s", e.getMessage());
            if (log.isDebugEnabled()) {
                log.debug(errorMessage, e);
            }
            throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_VALUE);
        } catch (org.wso2.carbon.user.core.UserStoreException e) {
            // Sometimes client exceptions are wrapped in the super class.
            // Therefore checking for possible client exception.
            Throwable ex = ExceptionUtils.getRootCause(e);
            if (ex instanceof UserStoreClientException) {
                String errorMessage = String.format("Error in obtaining role names from user store. %s",
                        ex.getMessage());
                if (log.isDebugEnabled()) {
                    log.debug(errorMessage, ex);
                }
                throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_VALUE);
            }
            String errMsg = "Error in obtaining role names from user store.";
            errMsg += e.getMessage();
            throw resolveError(e, errMsg);
        } catch (UserStoreException e) {
            String errMsg = "Error in retrieving role names from user store.";
            throw resolveError(e, errMsg);
        } catch (IdentitySCIMException | BadRequestException e) {
            throw new CharonException("Error in retrieving SCIM Group information from database.", e);
        }
        groupsResponse.setTotalGroups(totalGroupCount);
        groupsResponse.setGroups(groupList);
        return groupsResponse;
    }

    /**
     * Maps a displayName filter to a user store role filter, or returns null if it cannot be pushed down.
     */
    private String buildGroupNameFilterPattern(ExpressionNode node) {

        // Filters on members or user attributes resolve groups through their users.
        if (!SCIMConstants.GroupSchemaConstants.DISPLAY_NAME_URI.equals(node.getAttributeValue())) {
            return null;
        }
        String value = node.getValue();
        // The unpaginated path escapes '_' and maps '*' and '?', so such values keep that path.
        if (value == null || StringUtils.containsAny(value, SQL_AND_SCIM_FILTER_METACHARACTERS)) {
            return null;
        }
        String operation = node.getOperation();
        if (SCIMCommonConstants.EQ.equalsIgnoreCase(operation)) {
            return value;
        } else if (SCIMCommonConstants.SW.equalsIgnoreCase(operation)) {
            return value + SCIMCommonConstants.ANY;
        } else if (SCIMCommonConstants.EW.equalsIgnoreCase(operation)) {
            return SCIMCommonConstants.ANY + value;
        } else if (SCIMCommonConstants.CO.equalsIgnoreCase(operation)) {
            return SCIMCommonConstants.ANY + value + SCIMCommonConstants.ANY;
        }
        return null;
    }

    /**
     * Returns the domain qualified role filter if a single user store can serve the listing, otherwise null.
     */
    private String resolvePagedGroupNameFilter(String domainName, String filter) {

        // Hybrid roles live outside the user store, and a request without a domain spans every user store.
        if (filter == null || StringUtils.isBlank(domainName) || isInternalOrApplicationGroup(domainName)) {
            return null;
        }
        // An unknown domain keeps the unpaginated path, which reports the error.
        if (carbonUM.getSecondaryUserStoreManager(domainName) == null) {
            return null;
        }
        return domainName + CarbonConstants.DOMAIN_SEPARATOR + filter;
    }

    /**
     * Lists one page of group names from the user store, or returns null if the store cannot page. Below the store's
     * MaxRoleNameListLength one group more than the page is requested and dropped, so the page tells whether a group
     * follows it; at that limit the store returns no more than the page, so a full page may have more.
     */
    private GroupNamePage listPagedGroupNames(String pagedFilter, String domainName, int startIndex, Integer count)
            throws org.wso2.carbon.user.core.UserStoreException {

        if (pagedFilter == null) {
            return null;
        }
        int limit = resolveGroupPageLimit(domainName, count);
        if (limit <= 0) {
            return null;
        }
        boolean probe = limit < getMaxGroupPageSize(domainName);
        try {
            // The user store takes the one based start index as its offset.
            List<String> names = Arrays.asList(carbonUM.listRoleNames(pagedFilter, probe ? limit + 1 : limit,
                    startIndex));
            return new GroupNamePage(new LinkedHashSet<>(names.subList(0, Math.min(names.size(), limit))),
                    probe ? names.size() > limit : names.size() >= limit);
        } catch (org.wso2.carbon.user.core.NotImplementedException e) {
            if (log.isDebugEnabled()) {
                log.debug("Paginated group listing is not available for the user store domain: " + domainName, e);
            }
            return null;
        }
    }

    /**
     * Returns the total for a paged listing, or null if there is no page or the user store cannot count its roles.
     */
    private Integer countPagedGroupNames(String pagedFilter, String domainName, int startIndex, GroupNamePage page)
            throws org.wso2.carbon.user.core.UserStoreException {

        if (page == null) {
            return null;
        }
        // Listing and count share a predicate, so a first page with no group after it already holds every match.
        if (startIndex <= 1 && !page.hasMore) {
            return page.names.size();
        }
        try {
            return (int) Math.min(carbonUM.countRoleNames(pagedFilter), Integer.MAX_VALUE);
        } catch (org.wso2.carbon.user.core.NotImplementedException e) {
            // The user store pages its role listing but cannot count it. The caller resolves the total from the page.
            if (log.isDebugEnabled()) {
                log.debug("Paginated group count is not available for the user store domain: " + domainName, e);
            }
            return null;
        }
    }

    /**
     * Page size: the smaller of the requested count and the user store's MaxRoleNameListLength.
     */
    private int resolveGroupPageLimit(String domainName, Integer count) {

        int pageSize = getMaxGroupPageSize(domainName);
        return count == null ? pageSize : Math.min(count, pageSize);
    }

    /**
     * Reads MaxRoleNameListLength of the user store, falling back to the user core default.
     */
    private int getMaxGroupPageSize(String domainName) {

        int givenMax = UserCoreConstants.MAX_USER_ROLE_LIST;
        UserStoreManager userStoreManager = carbonUM.getSecondaryUserStoreManager(domainName);
        if (userStoreManager == null) {
            return givenMax;
        }
        String maxGroupListLength = userStoreManager.getRealmConfiguration()
                .getUserStoreProperty(UserCoreConstants.RealmConfig.PROPERTY_MAX_ROLE_LIST);
        if (StringUtils.isNotBlank(maxGroupListLength)) {
            try {
                givenMax = Integer.parseInt(maxGroupListLength);
            } catch (NumberFormatException e) {
                if (log.isDebugEnabled()) {
                    log.debug("Invalid " + UserCoreConstants.RealmConfig.PROPERTY_MAX_ROLE_LIST + " in the user "
                            + "store domain: " + domainName + ". Using the default: " + givenMax, e);
                }
            }
        }
        return givenMax;
    }

    /**
     * Total for a page from a store that cannot count its roles: exact when no group follows the page, otherwise
     * one more than the rows served, raised to the figure of the unpaginated listing (filtered when a filter is
     * given) while the rows served are below the store's cap, since that figure is capped per search base. An
     * empty page past the first proves nothing, so it reports that figure, as the fallback did; if that listing
     * fails, a page in hand keeps its lower bound and an empty page fails as the fallback did.
     */
    private int resolveUncountedPageTotal(String domainName, ExpressionNode filter, int startIndex,
                                          GroupNamePage page) throws CharonException {

        int served = Math.max(startIndex, 1) - 1 + page.names.size();
        if (!page.names.isEmpty() && !page.hasMore) {
            return served;
        }
        int lowerBound = page.names.isEmpty() ? 0 : served + 1;
        if (!page.names.isEmpty() && served >= getMaxGroupPageSize(domainName)) {
            return lowerBound;
        }
        try {
            int legacyCount = filter == null ? listLegacyGroupNames(domainName).size()
                    : listLegacyFilteredGroupNames(filter, domainName).size();
            return Math.max(lowerBound, legacyCount);
        } catch (UserStoreException | IdentitySCIMException | CharonException e) {
            if (page.names.isEmpty()) {
                // Nothing in hand: the listing failed, as it did before paging.
                if (e instanceof CharonException) {
                    throw (CharonException) e;
                }
                throw new CharonException("Error in obtaining role names from user store.", e);
            }
            // The page is already in hand; the unpaginated listing only raised the figure.
            if (log.isDebugEnabled()) {
                log.debug("Unpaginated group listing failed for the user store domain: " + domainName, e);
            }
            return lowerBound;
        }
    }

    /**
     * One page of group names and whether the user store holds a group beyond it.
     */
    private static final class GroupNamePage {

        private final Set<String> names;
        private final boolean hasMore;

        private GroupNamePage(Set<String> names, boolean hasMore) {

            this.names = names;
            this.hasMore = hasMore;
        }
    }

    /**
     * Every group name of the domain, or of every store when no domain is given, through the unpaginated listing,
     * which the user store caps.
     */
    private Set<String> listLegacyGroupNames(String domainName) throws UserStoreException, IdentitySCIMException {

        return carbonUM.isRoleAndGroupSeparationEnabled() ? getGroupNamesForGroupsEndpoint(domainName)
                : getRoleNamesForGroupsEndpoint(domainName);
    }

    /**
     * Every group name matching the filter through the unpaginated listing, which the user store caps.
     */
    private List<String> listLegacyFilteredGroupNames(ExpressionNode node, String domainName)
            throws org.wso2.carbon.user.core.UserStoreException, CharonException {

        List<String> groupsList = new ArrayList<>(getGroupList(node, domainName));
        // Remove roles, if the role and group separation feature is enabled.
        if (carbonUM.isRoleAndGroupSeparationEnabled()) {
            groupsList.removeIf(SCIMCommonUtils::isHybridRole);
        }
        return groupsList;
    }

    /**
     * Get role names according to the given domain. If the domain is not specified, roles of all the user
     * stores will be returned.
     *
     * @param domainName Domain name
     * @return Roles List
     * @throws UserStoreException
     * @throws IdentitySCIMException
     */
    private Set<String> getRoleNamesForGroupsEndpoint(String domainName)
            throws UserStoreException, IdentitySCIMException {

        SCIMGroupHandler groupHandler = new SCIMGroupHandler(carbonUM.getTenantId());
        if (StringUtils.isEmpty(domainName)) {
            Set<String> roleNames = new HashSet<>(Arrays.asList(carbonUM.getRoleNames()));
            Set<String> scimRoles = groupHandler.listSCIMRoles();
            List<String> scimDisabledHybridRoles = getSCIMDisabledHybridRoleList(roleNames, scimRoles);
            if (!scimDisabledHybridRoles.isEmpty()) {
                if (CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME) {
                    createSCIMAttributesForSCIMDisabledHybridRoles(scimDisabledHybridRoles);
                }
                roleNames.addAll(scimDisabledHybridRoles);
            }
            return roleNames;
        } else {
            // If the domain is specified create a attribute value with the domain name.
            String searchValue = domainName + CarbonConstants.DOMAIN_SEPARATOR + SCIMCommonConstants.ANY;

            List<String> roleList;
            // Retrieve roles using the above search value.
            if (isInternalOrApplicationGroup(domainName)) {
                // Support for hybrid roles listing with domain parameter. ex: domain=Application.
                roleList = filterHybridRoles(domainName, searchValue);
            } else {
                // Retrieve roles using the above attribute value.
                roleList = Arrays.asList(((AbstractUserStoreManager) carbonUM)
                        .getRoleNames(searchValue, MAX_ITEM_LIMIT_UNLIMITED, true, true, true));
            }
            Set<String> roleNames = new HashSet<>(roleList);
            Set<String> scimRoles = groupHandler.listSCIMRoles();
            List<String> scimDisabledHybridRoles = getSCIMDisabledHybridRoleList(roleNames, scimRoles);
            if (!scimDisabledHybridRoles.isEmpty()) {
                if (CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME) {
                    createSCIMAttributesForSCIMDisabledHybridRoles(scimDisabledHybridRoles);
                }
                roleNames.addAll(scimDisabledHybridRoles);
            }
            return roleNames;
        }
    }

    /**
     * Get group names according to the given domain. If the domain is not specified, groups of all the user
     * stores will be returned.
     *
     * @param domainName Domain name.
     * @return Roles List.
     * @throws UserStoreException    UserStoreException.
     * @throws IdentitySCIMException IdentitySCIMException.
     */
    private Set<String> getGroupNamesForGroupsEndpoint(String domainName)
            throws UserStoreException, IdentitySCIMException {

        if (StringUtils.isEmpty(domainName)) {
            Set<String> groupsList = new HashSet<>(Arrays.asList(carbonUM.getRoleNames()));
            // Remove roles.
            groupsList.removeIf(SCIMCommonUtils::isHybridRole);
            return groupsList;
        } else {
            String searchValue = domainName + CarbonConstants.DOMAIN_SEPARATOR + SCIMCommonConstants.ANY;
            // Retrieve roles using the above attribute value.
            List<String> roleList = Arrays
                    .asList(carbonUM.getRoleNames(searchValue, MAX_ITEM_LIMIT_UNLIMITED, true, true, true));
            return new HashSet<>(roleList);
        }
    }

    /**
     * Filter users according to a given filter.
     *
     * @param rootNode           Node
     * @param startIndex         Starting index of the results
     * @param count              Number of required results.
     * @param sortBy             SortBy
     * @param sortOrder          Sorting order
     * @param domainName         Domain name in the request
     * @param requiredAttributes Required attributes
     * @return List of filtered groups
     * @throws NotImplementedException Complex filters are used.
     * @throws CharonException         Unknown node operation.
     */
    private GroupsGetResponse filterGroups(Node rootNode, int startIndex, Integer count, String sortBy, String sortOrder,
                                      String domainName, Map<String, Boolean> requiredAttributes)
            throws NotImplementedException, CharonException, BadRequestException {

        // Handle count equals NULL scenario.
        count = handleLimitEqualsNULL(count);
        if (rootNode instanceof ExpressionNode) {
            return filterGroupsBySingleAttribute((ExpressionNode) rootNode, startIndex, count, sortBy, sortOrder,
                    domainName, requiredAttributes);
        } else if (rootNode instanceof OperationNode) {
            String error = "Complex filters are not supported yet";
            throw new NotImplementedException(error);
        } else {
            throw new CharonException("Unknown operation. Not either an expression node or an operation node.");
        }
    }

    /**
     * Filter groups with a single attribute.
     *
     * @param node               Expression node
     * @param startIndex         Starting index
     * @param count              Number of results required
     * @param sortBy             SortBy
     * @param sortOrder          Sorting order
     * @param domainName         Domain to be filtered
     * @param requiredAttributes Required attributes
     * @return Filtered groups
     * @throws CharonException Error in Filtering
     */
    private GroupsGetResponse filterGroupsBySingleAttribute(ExpressionNode node, int startIndex, int count, String sortBy,
                                                       String sortOrder, String domainName,
                                                       Map<String, Boolean> requiredAttributes)
            throws CharonException, BadRequestException {

        String attributeName = node.getAttributeValue();
        String filterOperation = node.getOperation();
        String attributeValue = node.getValue();
        if (log.isDebugEnabled()) {
            log.debug("Filtering groups with filter: " + attributeName + " + " + filterOperation + " + "
                    + attributeValue);
        }
        // Check whether the filter operation is supported for filtering in groups.
        if (isFilteringNotSupported(filterOperation) || SCIMCommonConstants.NE.equalsIgnoreCase(filterOperation)) {
            String errorMessage = "Filter operation: " + filterOperation + " is not supported for groups filtering.";
            throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_FILTER);
        }
        // Resolve the domain name in request according to 'FilterUsersAndGroupsOnlyFromPrimaryDomain' or
        // EnableFilteringEnhancements' properties in identity.xml or domain name embedded in the filter attribute
        // value.
        domainName = resolveDomain(domainName, node);
        List<Group> filteredGroups = new ArrayList<>();
        int totalGroupCount;
        try {
            List<String> groupsList;
            String pagedFilter = resolvePagedGroupNameFilter(domainName, buildGroupNameFilterPattern(node));
            Integer pageCount = count == 0 ? null : count;
            GroupNamePage pagedGroups = listPagedGroupNames(pagedFilter, domainName, startIndex, pageCount);
            Integer pagedGroupCount = countPagedGroupNames(pagedFilter, domainName, startIndex, pagedGroups);
            if (pagedGroupCount != null) {
                groupsList = new ArrayList<>(pagedGroups.names);
                totalGroupCount = pagedGroupCount;
            } else if (pagedGroups != null) {
                // The store pages its roles but cannot count them (LDAP).
                groupsList = new ArrayList<>(pagedGroups.names);
                totalGroupCount = resolveUncountedPageTotal(domainName, node, startIndex, pagedGroups);
            } else {
                groupsList = listLegacyFilteredGroupNames(node, domainName);

                totalGroupCount = groupsList.size();
                // Adjust startIndex and endIndex to ensure they are within bounds
                startIndex = Math.max(0, Math.min(startIndex - 1, totalGroupCount));
                int endIndex = (count == 0 || count > Integer.MAX_VALUE - startIndex) ?
                        totalGroupCount : Math.min(startIndex + count, totalGroupCount);

                groupsList = groupsList.subList(startIndex, endIndex);
            }

            for (String groupName : groupsList) {
                if (groupName != null && carbonUM.isExistingRole(groupName, false)) {
                    // Skip internal roles.
                    if (CarbonConstants.REGISTRY_ANONNYMOUS_ROLE_NAME.equals(groupName) || UserCoreUtil
                            .isEveryoneRole(groupName, carbonUM.getRealmConfiguration())) {
                        continue;
                    }
                    Group group = getRoleWithDefaultAttributes(groupName, requiredAttributes);
                    if (group != null && group.getId() != null) {
                        filteredGroups.add(group);
                    }
                } else {
                    // Returning null will send a resource not found error to client by Charon.
                    return new GroupsGetResponse(0, null);
                }
            }
        } catch (org.wso2.carbon.user.core.UserStoreException e) {
            String errorMsg = "Error in filtering groups by attribute name : " + attributeName + ", "
                    + "attribute value : " + attributeValue + " and filter operation : " + filterOperation;
            throw resolveError(e, errorMsg);
        } catch (UserStoreException e) {
            throw resolveError(e, "Error in filtering group with filter: " + attributeName + " + " +
                    filterOperation + " + " + attributeValue);
        }
        return new GroupsGetResponse(totalGroupCount, filteredGroups);
    }

    /**
     * Resolve the domain name in request according to 'FilterUsersAndGroupsOnlyFromPrimaryDomain' or
     * 'EnableFilteringEnhancements' properties in identity.xml or domain name embedded in the filter attribute value.
     *
     * @param domainName Domain name passed in the request.
     * @param node       Expression node
     * @return Domain name
     * @throws CharonException
     */
    private String resolveDomain(String domainName, ExpressionNode node) throws CharonException, BadRequestException {

        // Update the domain name if a domain is appended to the attribute value.
        domainName = resolveDomainInAttributeValue(domainName, node);

        // Apply filter enhancements if the domain is not specified in the request.
        if (StringUtils.isEmpty(domainName)) {
            domainName = getDomainWithFilterProperties(node);
        }
        return domainName;
    }

    /**
     * Check isFilterUsersAndGroupsOnlyFromPrimaryDomainEnabled() or isFilteringEnhancementsEnabled() which
     * enables filtering in primary domain only.
     *
     * @param node Expression node.
     * @return Primary domain name if properties are enabled or return NULL when properties are disabled.
     */
    private String getDomainWithFilterProperties(ExpressionNode node) {

        String primaryUSDomain = getPrimaryUserStoreDomain();
        if (isFilterUsersAndGroupsOnlyFromPrimaryDomainEnabled()) {
            return primaryUSDomain;
        } else if (isFilteringEnhancementsEnabled()) {
            // To maintain backward compatibility.
            if (SCIMCommonConstants.EQ.equalsIgnoreCase(node.getOperation())) {
                if (StringUtils.equals(node.getAttributeValue(), SCIMConstants.GroupSchemaConstants.DISPLAY_NAME_URI)) {
                    return primaryUSDomain;
                }
            }
        }
        // Domain value should be returned to indicate no special requirement for primary user store filtering.
        return "";
    }

    /**
     * Resolve domain name if a domain is attached to the attribute value.
     *
     * @param domainName Domain name in the request.
     * @param node       Expression Node.
     * @return Domain name
     */
    private String resolveDomainInAttributeValue(String domainName, ExpressionNode node)
            throws CharonException, BadRequestException {

        String attributeName = node.getAttributeValue();
        String attributeValue = node.getValue();
        String extractedDomain;
        if (StringUtils.equals(attributeName, SCIMConstants.GroupSchemaConstants.DISPLAY_NAME_URI) || StringUtils
                .equals(attributeName, SCIMConstants.GroupSchemaConstants.DISPLAY_URI) || StringUtils
                .equals(attributeName, SCIMConstants.GroupSchemaConstants.VALUE_URI)) {

            // Split the attribute value by domain separator. If a domain is embedded in the attribute value, then
            // the size of the array will be 2.
            String[] contentInAttributeValue = attributeValue.split(CarbonConstants.DOMAIN_SEPARATOR, 2);

            // Length less than 1 would indicate that there is no domain appended in front of the attribute value.
            if (contentInAttributeValue.length > 1) {
                if (log.isDebugEnabled()) {
                    log.debug(String.format("Attribute value: %s is embedded with a domain.", attributeValue));
                }
                String domainInAttributeValue = contentInAttributeValue[0];
                if (isInternalOrApplicationGroup(domainInAttributeValue)) {
                    extractedDomain = domainInAttributeValue;
                } else {
                    extractedDomain = domainInAttributeValue.toUpperCase();
                }
                validateExtractedDomain(domainName, attributeName, extractedDomain);

                // Remove the domain name from the attribute value and update it in the expression node.
                node.setValue(contentInAttributeValue[1]);
                return extractedDomain;
            } else {
                return domainName;
            }
        } else {
            // If the domain is not embedded, return domain name passed in the request.
            return domainName;
        }
    }

    /**
     * Get the role name with attributes.
     *
     * @param roleName           Role name
     * @param requiredAttributes Required attributes
     * @throws CharonException
     * @throws UserStoreException
     */
    private Group getRoleWithDefaultAttributes(String roleName, Map<String, Boolean> requiredAttributes)
            throws CharonException, UserStoreException, BadRequestException {

        String userStoreDomainName = IdentityUtil.extractDomainFromName(roleName);
        if (isInternalOrApplicationGroup(userStoreDomainName) || isSCIMEnabled(userStoreDomainName)) {
            if (log.isDebugEnabled()) {
                log.debug("SCIM is enabled for the user-store domain : " + userStoreDomainName + ". "
                        + "Including group with name : " + roleName + " in the response.");
            }
            try {
                return doGetGroup(roleName, !isMemberAttributeRequired(requiredAttributes),
                        !isRoleAttributeRequired(requiredAttributes));
            } catch (IdentitySCIMException e) {
                String errorMsg = "Error in retrieving SCIM Group information from database.";
                log.error(errorMsg, e);
                throw new CharonException(errorMsg, e);
            } catch (BadRequestException e) {
                throw new CharonException("Error in retrieving SCIM Group.", e);
            }
        } else {
            if (log.isDebugEnabled()) {
                log.debug("SCIM is disabled for the user-store domain : " + userStoreDomainName + ". Hence "
                        + "group with name : " + roleName + " is excluded in the response.");
            }
            // Return NULL implies that a group cannot be created.
            return null;
        }
    }

    @Override
    public void updateGroup(Group oldGroup, Group newGroup)
            throws CharonException, BadRequestException, ForbiddenException {

        try {
            doUpdateGroup(oldGroup, newGroup);
        } catch (UserStoreException e) {
            if (e instanceof org.wso2.carbon.user.core.UserStoreException && (StringUtils
                    .equals(UserCoreErrorConstants.ErrorMessages.ERROR_CODE_DUPLICATE_WHILE_WRITING_TO_DATABASE
                            .getCode(), ((org.wso2.carbon.user.core.UserStoreException) e).getErrorCode()) ||
                    StringUtils.equals(UserCoreErrorConstants.ErrorMessages
                                    .ERROR_CODE_DUPLICATE_WHILE_UPDATING_USER_OF_ROLE.getCode(),
                            ((org.wso2.carbon.user.core.UserStoreException) e).getErrorCode()))) {
                // This handles the scenario where a unique key violation exception occurs when concurrent group
                // patch requests try to add the same users to the group.
                return;
            }
            handleErrorsOnRoleNamePolicy(e);
            throw resolveError(e, e.getMessage());
        } catch (IdentitySCIMException e) {
            throw new CharonException(e.getMessage(), e);
        } catch (IdentityApplicationManagementException e) {
            throw new CharonException("Error retrieving User Store name. ", e);
        } catch (BadRequestException | CharonException e) {
            throw new CharonException("Error in updating the group", e);
        } catch (org.wso2.carbon.identity.authorization.common.exception.ForbiddenException e) {
            throw new ForbiddenException("User does not have permission to update group: " + oldGroup.getDisplayName(),
                    e.getMessage());
        }
    }

    @Override
    public void patchGroup(String groupId, String currentGroupName, Map<String, List<PatchOperation>> patchOperations)
            throws NotImplementedException, BadRequestException, CharonException,
            NotFoundException, ForbiddenException {

        doPatchGroup(groupId, currentGroupName, patchOperations);
    }

    @Override
    public Group patchGroup(String groupId, String currentGroupName, Map<String, List<PatchOperation>> patchOperations,
                            Map<String, Boolean> requiredAttributes) throws NotImplementedException,
            BadRequestException, CharonException, NotFoundException, ForbiddenException {

        doPatchGroup(groupId, currentGroupName, patchOperations);
        return getGroup(groupId, requiredAttributes);
    }

    private void doPatchGroup(String groupId, String currentGroupName, Map<String, List<PatchOperation>> patchOperations) throws
            NotImplementedException, BadRequestException, CharonException, NotFoundException,
            ForbiddenException {

        if (log.isDebugEnabled()) {
            log.debug("Updating group: " + currentGroupName);
        }
        try {
            validateOperationScopes(BULK_UPDATE_GROUP_OP);
            List<PatchOperation> displayNameOperations = new ArrayList<>();
            List<PatchOperation> memberOperations = new ArrayList<>();
            String newGroupName = currentGroupName;
            for (List<PatchOperation> patchOperationList : patchOperations.values()) {
                for (PatchOperation patchOperation : patchOperationList) {
                    if (StringUtils.equals(SCIMConstants.GroupSchemaConstants.DISPLAY_NAME,
                            patchOperation.getAttributeName())) {
                        displayNameOperations.add(patchOperation);
                    } else if (StringUtils.equals(SCIMConstants.GroupSchemaConstants.MEMBERS,
                            patchOperation.getAttributeName())) {
                        memberOperations.add(patchOperation);
                    }
                }
            }

            Collections.reverse(displayNameOperations);

            if (isNotEmpty(displayNameOperations)) {
                newGroupName = (String) displayNameOperations.get(0).getValues();
                setGroupDisplayName(groupId, currentGroupName, newGroupName);
            }

            Collections.sort(memberOperations);
            Set<String> addedMembers = new HashSet<>();
            Set<String> deletedMembers = new HashSet<>();
            Set<Object> newlyAddedMemberIds = new HashSet<>();
            Set<Object> deletedMemberIds = new HashSet<>();

            for (PatchOperation memberOperation : memberOperations) {
                if (memberOperation.getValues() instanceof Map) {
                    Map<String, String> memberObject = (Map<String, String>) memberOperation.getValues();
                    prepareAddedRemovedMemberLists(addedMembers, deletedMembers, newlyAddedMemberIds,
                            deletedMemberIds, memberOperation, memberObject);
                } else if (memberOperation.getValues() instanceof List) {
                    List<Map<String, String>> memberOperationValues =
                            (List<Map<String, String>>) memberOperation.getValues();
                    for (Map<String, String> memberObject : memberOperationValues) {
                        prepareAddedRemovedMemberLists(addedMembers, deletedMembers, newlyAddedMemberIds,
                                deletedMemberIds, memberOperation, memberObject);
                    }
                }
            }

            String userStoreDomainForGroup = IdentityUtil.extractDomainFromName(newGroupName);
            Set<String> temporaryMembers = new HashSet<>();

            if (isNotInternalOrApplicationGroup(userStoreDomainForGroup) && (!addedMembers.isEmpty()
                    || !deletedMembers.isEmpty())) {
                for (String member : addedMembers) {
                    String username = UserCoreUtil.addDomainToName(UserCoreUtil.removeDomainFromName(member),
                            userStoreDomainForGroup);
                    temporaryMembers.add(username);
                }

                addedMembers.clear();
                addedMembers.addAll(temporaryMembers);
                temporaryMembers.clear();

                for (String member : deletedMembers) {
                    if (addedMembers.isEmpty() && StringUtils.isBlank(member)) {
                        throw new BadRequestException(ResponseCodeConstants.INVALID_VALUE);
                    }
                    if (StringUtils.isNotBlank(member)) {
                        String username = UserCoreUtil.addDomainToName(UserCoreUtil.removeDomainFromName(member),
                                userStoreDomainForGroup);
                        temporaryMembers.add(username);
                    }
                }

                deletedMembers.clear();
                deletedMembers.addAll(temporaryMembers);
            }

            // Check for deleted members.
            Set<String> deletedMemberIdsFromUserstore =
                    getMemberValuesFromUserstore(deletedMembers, userStoreDomainForGroup, newGroupName);

            // Check for added members.
            Set<String> addedMemberIdsFromUserstore =
                    getMemberValuesFromUserstore(addedMembers, userStoreDomainForGroup, newGroupName);

            // Validate the memberIds sent in the update request against the Ids retrieved from the user store.
            if (isNotEmpty(addedMembers)) {
                validateUserIds(addedMemberIdsFromUserstore, newlyAddedMemberIds);
                filterExistingGroupMembers(newGroupName, addedMemberIdsFromUserstore);
            }

            if (isNotEmpty(deletedMemberIds)) {
                validateUserIds(deletedMemberIdsFromUserstore, deletedMemberIds);
            }

            /*
            Set thread local property to signal the downstream SCIMUserOperationListener
            about the provisioning route.
            */
            SCIMCommonUtils.setThreadLocalIsManagedThroughSCIMEP(true);

            /*
            We do not update Identity_SCIM DB here since it is updated in SCIMUserOperationListener's methods.
            Update the group with added members and deleted members.
            */
            if (isNotEmpty(addedMembers) || isNotEmpty(deletedMembers)) {
                carbonUM.updateUserListOfRoleWithID(newGroupName,
                        deletedMemberIdsFromUserstore.toArray(new String[0]),
                        addedMemberIdsFromUserstore.toArray(new String[0]));
            }

            // Update the group name in UM_HYBRID_GROUP_ROLE table only when the group name actually changed.
            if (!StringUtils.equals(currentGroupName, newGroupName)) {
                carbonUM.updateGroupName(currentGroupName, newGroupName);
            }
        } catch (UserStoreException e) {
            if (e instanceof org.wso2.carbon.user.core.UserStoreException && (StringUtils
                    .equals(UserCoreErrorConstants.ErrorMessages.ERROR_CODE_DUPLICATE_WHILE_WRITING_TO_DATABASE
                            .getCode(), ((org.wso2.carbon.user.core.UserStoreException) e).getErrorCode()) ||
                    StringUtils.equals(UserCoreErrorConstants.ErrorMessages
                                    .ERROR_CODE_DUPLICATE_WHILE_UPDATING_USER_OF_ROLE.getCode(),
                            ((org.wso2.carbon.user.core.UserStoreException) e).getErrorCode()))) {
                // This handles the scenario where a unique key violation exception occurs when concurrent group
                // patch requests try to add the same users to the group.
                return;
            }
            if (e instanceof org.wso2.carbon.user.core.UserStoreException && StringUtils
                    .equals(ERROR_CODE_NON_EXISTING_USER.getCode(),
                            ((org.wso2.carbon.user.core.UserStoreException) e).getErrorCode())) {
                log.error(ERROR_CODE_NON_EXISTING_USER.getMessage(), e);
                throw new BadRequestException(ResponseCodeConstants.INVALID_VALUE);
            }
            throw resolveError(e, e.getMessage());
        } catch (IdentitySCIMException e) {
            throw new CharonException(e.getMessage(), e);
        } catch (IdentityApplicationManagementException e) {
            throw new CharonException("Error retrieving User Store name. ", e);
        } catch (org.wso2.carbon.identity.authorization.common.exception.ForbiddenException e) {
            throw new ForbiddenException("User does not have permission to update group: " + currentGroupName,
                    e.getMessage());
        }
    }

    /**
     * Check whether the users in the set are already existing in the group and remove existing users from the set.
     *
     * @param groupName                     Domain qualified group name.
     * @param addedMemberIdsFromUserstore   Set of user ids.
     */
    private void filterExistingGroupMembers(String groupName, Set<String> addedMemberIdsFromUserstore) throws
            org.wso2.carbon.user.core.UserStoreException {

        for (String memberId : new ArrayList<>(addedMemberIdsFromUserstore)) {
            if (carbonUM.isUserInRoleWithID(memberId, groupName)) {
                addedMemberIdsFromUserstore.remove(memberId);
            }
        }
    }

    private void prepareAddedRemovedMemberLists(Set<String> addedMembers, Set<String> removedMembers,
                                                Set<Object> newlyAddedMemberIds, Set<Object> deletedMemberIds,
                                                PatchOperation memberOperation, Map<String, String> memberObject)
            throws UserStoreException {

        if (StringUtils.isEmpty(memberObject.get(SCIMConstants.GroupSchemaConstants.DISPLAY))) {
            List<org.wso2.carbon.user.core.common.User> userListWithID =
                    carbonUM.getUserListWithID(SCIMConstants.CommonSchemaConstants.ID_URI,
                            memberObject.get(SCIMConstants.GroupSchemaConstants.VALUE), null);
            if (isNotEmpty(userListWithID)) {
                memberObject.put(SCIMConstants.GroupSchemaConstants.DISPLAY, userListWithID.get(0).getUsername());
                memberOperation.setValues(memberObject);
            }
        }

        if (StringUtils.equals(memberOperation.getOperation(), SCIMConstants.OperationalConstants.ADD)) {
            removedMembers.remove(memberObject.get(SCIMConstants.GroupSchemaConstants.DISPLAY));
            addedMembers.add(memberObject.get(SCIMConstants.GroupSchemaConstants.DISPLAY));
            newlyAddedMemberIds.add(memberObject.get(SCIMConstants.GroupSchemaConstants.VALUE));
        } else if (StringUtils.equals(memberOperation.getOperation(),
                SCIMConstants.OperationalConstants.REMOVE)) {
            addedMembers.remove(memberObject.get(SCIMConstants.GroupSchemaConstants.DISPLAY));
            removedMembers.add(memberObject.get(SCIMConstants.GroupSchemaConstants.DISPLAY));
        }
    }

    private void setGroupDisplayName(String groupId, String oldGroupName, String newGroupName)
            throws IdentityApplicationManagementException, CharonException, BadRequestException, IdentitySCIMException,
            UserStoreException {

        String userStoreDomainFromSP = getUserStoreDomainFromSP();

        String oldGroupDomain = IdentityUtil.extractDomainFromName(oldGroupName);
        if (userStoreDomainFromSP != null && !userStoreDomainFromSP.equalsIgnoreCase(oldGroupDomain)) {
            throw new CharonException("Group :" + oldGroupName + "is not belong to user store " +
                    userStoreDomainFromSP + "Hence group updating fail");
        }

        // If the updated group name does not contain a user store domain, it will be returned as PRIMARY.
        String updatedGroupDomain = IdentityUtil.extractDomainFromName(newGroupName);

        if (isPrimaryDomain(updatedGroupDomain) && !isPrimaryDomain(oldGroupDomain)) {
            /*
            This is the case where the updated group name did not contain a domain name but was returned as PRIMARY
            from IdentityUtil.extractDomainFromName() method.
            */
            String newGroupNameWithoutDomain = UserCoreUtil.removeDomainFromName(newGroupName);
            newGroupName = IdentityUtil.addDomainToName(newGroupNameWithoutDomain, oldGroupDomain);
        } else if (!oldGroupDomain.equals(updatedGroupDomain)) {
            // This is the case where the updated group domain does not match the old group's domain.
            throw new IdentitySCIMException(
                    "User store domain of the group is not matching with the given SCIM group Id.");
        }

        oldGroupName = SCIMCommonUtils.getGroupNameWithDomain(oldGroupName);
        newGroupName = SCIMCommonUtils.getGroupNameWithDomain(newGroupName);

        if (!StringUtils.equals(oldGroupName, newGroupName)) {
            // Update group name in carbon UM.
            carbonUM.renameGroup(groupId, newGroupName);
        }
    }

    @Override
    public Group updateGroup(Group oldGroup, Group newGroup, Map<String, Boolean> requiredAttributes)
            throws CharonException, BadRequestException, ForbiddenException {

        try {
            boolean updated = doUpdateGroup(oldGroup, newGroup);
            if (updated) {
                if (log.isDebugEnabled()) {
                    log.debug("Group: " + oldGroup.getDisplayName() + " is updated through SCIM.");
                }
                // In case the duplicate existing in the newGroup, query the corresponding group
                // again and return it.
                return getGroup(newGroup.getId(), requiredAttributes);
            } else {
                log.warn("There is no updated field in the group: " + oldGroup.getDisplayName()
                        + ". Therefore ignoring the provisioning.");
                // Hence no changes were done, return original group. There are some cases, new group can have
                // duplicated members.
                return oldGroup;
            }
        } catch (UserStoreException e) {
            if (e instanceof org.wso2.carbon.user.core.UserStoreException && (StringUtils
                    .equals(UserCoreErrorConstants.ErrorMessages.ERROR_CODE_DUPLICATE_WHILE_WRITING_TO_DATABASE
                            .getCode(), ((org.wso2.carbon.user.core.UserStoreException) e).getErrorCode()) ||
                    StringUtils.equals(UserCoreErrorConstants.ErrorMessages
                                    .ERROR_CODE_DUPLICATE_WHILE_UPDATING_USER_OF_ROLE.getCode(),
                            ((org.wso2.carbon.user.core.UserStoreException) e).getErrorCode()))) {
                // This handles the scenario where a unique key violation exception occurs when concurrent group
                // patch requests try to add the same users to the group.
                return getGroup(newGroup.getId(), requiredAttributes);
            }
            handleErrorsOnRoleNamePolicy(e);
            throw resolveError(e, e.getMessage());
        } catch (IdentitySCIMException e) {
            throw new CharonException(e.getMessage(), e);
        } catch (IdentityApplicationManagementException e) {
            throw new CharonException("Error retrieving User Store name. ", e);
        } catch (CharonException e) {
            throw new CharonException("Error in updating the group", e);
        } catch (org.wso2.carbon.identity.authorization.common.exception.ForbiddenException e) {
            throw new ForbiddenException("User does not have permission to update group: " + oldGroup.getDisplayName(),
                    e.getMessage());
        }
    }

    public boolean doUpdateGroup(Group oldGroup, Group newGroup) throws CharonException, IdentitySCIMException,
            BadRequestException, IdentityApplicationManagementException, org.wso2.carbon.user.core.UserStoreException,
            org.wso2.carbon.identity.authorization.common.exception.ForbiddenException {

        validateOperationScopes(BULK_UPDATE_GROUP_OP);
        setGroupDisplayName(oldGroup, newGroup);
        if (log.isDebugEnabled()) {
            log.debug("Updating group: " + oldGroup.getDisplayName());
        }

        String userStoreDomainForGroup = IdentityUtil.extractDomainFromName(newGroup.getDisplayName());

        if (isNotEmpty(newGroup.getMembers()) && isNotInternalOrApplicationGroup(userStoreDomainForGroup)) {
            appendDomainToMembers(newGroup, userStoreDomainForGroup);
        }

        /*
            Set thread local property to signal the downstream SCIMUserOperationListener
            about the provisioning route.
        */
        SCIMCommonUtils.setThreadLocalIsManagedThroughSCIMEP(true);

        Set<String> membersInOldGroup = new HashSet<>(oldGroup.getMembersWithDisplayName());
        Set<String> membersInUpdatedGroup = new HashSet<>(newGroup.getMembersWithDisplayName());

        // Check for deleted members
        Set<String> deletedMembers = getDeletedMemberUsernames(membersInOldGroup, membersInUpdatedGroup);
        Set<String> deletedMemberIdsFromUserstore =
                getMemberValuesFromUserstore(deletedMembers, userStoreDomainForGroup, oldGroup.getDisplayName());

        // Check for added members
        Set<String> addedMembers = getAddedMemberUsernames(membersInOldGroup, membersInUpdatedGroup);
        Set<String> addedMemberIdsFromUserstore =
                getMemberValuesFromUserstore(addedMembers, userStoreDomainForGroup, oldGroup.getDisplayName());

        // Find out added userIds from the updated group.
        Set<Object> newlyAddedMemberIds = getNewlyAddedMemberIds(oldGroup, newGroup);

        // Validate the memberIds sent in the update request against the Ids retrieved from the user store.
        if (isNotEmpty(addedMembers)) {
            validateUserIds(addedMemberIdsFromUserstore, newlyAddedMemberIds);
        }

        // We do not update Identity_SCIM DB here since it is updated in SCIMUserOperationListener's methods.
        // Update name if it is changed.
        String oldGroupDisplayName = oldGroup.getDisplayName();
        String newGroupDisplayName = newGroup.getDisplayName();

        boolean updated = false;
        if (isGroupDisplayNameChanged(oldGroupDisplayName, newGroupDisplayName)) {
            // Update group name in carbon UM
            carbonUM.renameGroup(oldGroup.getId(), newGroupDisplayName);
            updated = true;
        }
        // Update the group with added members and deleted members.
        if (isNotEmpty(addedMembers) || isNotEmpty(deletedMembers)) {
            carbonUM.updateUserListOfRoleWithID(newGroupDisplayName,
                    deletedMemberIdsFromUserstore.toArray(new String[0]),
                    addedMemberIdsFromUserstore.toArray(new String[0]));
            updated = true;
        }
        return updated;
    }

    private Set<String> getAddedMemberUsernames(Set<String> oldMembers, Set<String> newMembers) {

        Set<String> addedMembers = new HashSet<>(newMembers);
        addedMembers.removeAll(oldMembers);
        return addedMembers;
    }

    private Set<String> getDeletedMemberUsernames(Set<String> oldMembers, Set<String> newMembers) {

        Set<String> deletedMembers = new HashSet<>(oldMembers);
        deletedMembers.removeAll(newMembers);
        return deletedMembers;
    }

    private Set<Object> getNewlyAddedMemberIds(Group oldGroup, Group newGroup) {

        Set<Object> newlyAddedUserIds = new HashSet<>(newGroup.getMembers());
        Set<Object> oldGroupUserIds = new HashSet<>(oldGroup.getMembers());
        if (isNotEmpty(oldGroupUserIds)) {
            // We will be left with the newly added userIds.
            newlyAddedUserIds.removeAll(oldGroupUserIds);
        }
        return newlyAddedUserIds;
    }

    private Set<String> getMemberValuesFromUserstore(Set<String> memberUsernames, String userStoreDomainOfGroup,
                                                     String displayName) throws IdentitySCIMException,
            org.wso2.carbon.user.core.UserStoreException, BadRequestException {

        Set<String> memberUserIds = new HashSet<>();
        for (String userName : memberUsernames) {
            // Compare user store domain of group and user store domain of user name, if there is a mismatch do not
            // update the group.
            String userStoreDomainOfUser = IdentityUtil.extractDomainFromName(userName);
            if (!isInternalOrApplicationGroup(userStoreDomainOfGroup) && !userStoreDomainOfGroup
                    .equalsIgnoreCase(userStoreDomainOfUser)) {
                throw new IdentitySCIMException(
                        String.format("%s doesn't belongs to user store: %s", userName, userStoreDomainOfGroup));
            }

            String usernameClaimUri = UserCoreClaimConstants.USERNAME_CLAIM_URI;

            // If primary login identifier claim is enabled, search for that claim in the user store.
            if (isLoginIdentifiersEnabled() && StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim())) {
                usernameClaimUri = getPrimaryLoginIdentifierClaim();
            }

            UserStoreManager userStoreManager = carbonUM.getSecondaryUserStoreManager(userStoreDomainOfUser);
            // Check if the user ids & associated user name sent in updated (new) group exist in the user store.
            String userId = null;
            if (userStoreManager != null) {
                userId = ((AbstractUserStoreManager) userStoreManager)
                        .getUserIDFromProperties(usernameClaimUri, UserCoreUtil.removeDomainFromName(userName),
                                UserCoreConstants.DEFAULT_PROFILE);
            }
            if (StringUtils.isEmpty(userId)) {
                String error = "User: " + userName + " doesn't exist in the user store. Hence can not update the " +
                        "group: " + displayName;
                throw new BadRequestException(error, ResponseCodeConstants.INVALID_VALUE);
            }
            memberUserIds.add(userId);
        }
        return memberUserIds;
    }

    private void validateUserIds(Set<String> addedMemberIdsFromUserstore, Set<Object> newlyAddedMemberIds) throws
            BadRequestException {

        for (Object addedUserId : newlyAddedMemberIds) {
            if (!addedMemberIdsFromUserstore.contains(addedUserId.toString())) {
                throw new BadRequestException(String.format("Provided SCIM user Id: %s doesn't match with the "
                        + "userID obtained from user-store for the provided username.", addedUserId.toString()),
                        ResponseCodeConstants.INVALID_VALUE);
            }
        }
    }

    private void setGroupDisplayName(Group oldGroup, Group newGroup)
            throws IdentityApplicationManagementException, CharonException, BadRequestException, IdentitySCIMException {

        String userStoreDomainFromSP = getUserStoreDomainFromSP();

        String oldGroupDomain = IdentityUtil.extractDomainFromName(oldGroup.getDisplayName());
        if (userStoreDomainFromSP != null && !userStoreDomainFromSP.equalsIgnoreCase(oldGroupDomain)) {
            throw new CharonException("Group :" + oldGroup.getDisplayName() + "is not belong to user store " +
                    userStoreDomainFromSP + "Hence group updating fail");
        }

        // If the updated group name does not contain a user store domain, it will be returned as PRIMARY.
        String updatedGroupDomain = IdentityUtil.extractDomainFromName(newGroup.getDisplayName());

        if (isPrimaryDomain(updatedGroupDomain) && !isPrimaryDomain(oldGroupDomain)) {
            // This is the case where the updated group name did not contain a domain name but was returned as PRIMARY
            // from IdentityUtil.extractDomainFromName() method.
            String newGroupNameWithoutDomain = UserCoreUtil.removeDomainFromName(newGroup.getDisplayName());
            newGroup.setDisplayName(IdentityUtil.addDomainToName(newGroupNameWithoutDomain, oldGroupDomain));
        } else if (!oldGroupDomain.equals(updatedGroupDomain)) {
            // This is the case where the updated group domain does not match the old group's domain.
            throw new IdentitySCIMException(
                    "User store domain of the group is not matching with the given SCIM group Id.");
        }

        newGroup.setDisplayName(SCIMCommonUtils.getGroupNameWithDomain(newGroup.getDisplayName()));
        oldGroup.setDisplayName(SCIMCommonUtils.getGroupNameWithDomain(oldGroup.getDisplayName()));
    }

    private boolean isPrimaryDomain(String newGroupDomainName) {

        return newGroupDomainName.equals(IdentityUtil.getPrimaryDomainName());
    }

    private boolean isGroupDisplayNameChanged(String oldGroupDisplayName, String newGroupDisplayName) {

        return !oldGroupDisplayName.equals(newGroupDisplayName);
    }

    private org.wso2.carbon.user.core.common.User getUserFromUsername(String username)
            throws org.wso2.carbon.user.core.UserStoreException {

        List<org.wso2.carbon.user.core.common.User> coreUsers = carbonUM.getUserListWithID(
                UserCoreClaimConstants.USERNAME_CLAIM_URI, username, UserCoreConstants.DEFAULT_PROFILE);

        if (!coreUsers.isEmpty()) {
            // TODO: Should we throw an exception if multiple users are found?
            return coreUsers.get(0);
        }

        return null;
    }

    /**
     * Perform user validation, check provided added member(s) details are exists in the user store. Else throw
     * corresponding error
     *
     * @param userId
     * @param userStoreDomainForGroup
     * @param displayName
     * @param addedUserIdsList
     * @throws IdentitySCIMException
     * @throws org.wso2.carbon.user.core.UserStoreException
     */
    private void doUserValidation(String userId, String userStoreDomainForUser, String userStoreDomainForGroup,
                                  String displayName,
                                  List<Object> addedUserIdsList)
            throws IdentitySCIMException, org.wso2.carbon.user.core.UserStoreException {

        // Compare user store domain of group and user store domain of user name, if there is a mismatch do not
        // update the group.
        if (!isInternalOrApplicationGroup(userStoreDomainForGroup) && !userStoreDomainForGroup
                .equalsIgnoreCase(userStoreDomainForUser)) {
            throw new IdentitySCIMException(userId + " does not belongs to user store " + userStoreDomainForGroup);
        }

        // Check if the user ids & associated user name sent in updated (new) group exist in the user store.
        if (StringUtils.isEmpty(userId)) {
            String error = "User: " + userId + " doesn't exist in the user store. Hence can not update the "
                    + "group: " + displayName;
            throw new IdentitySCIMException(error);
        } else {
            if (!UserCoreUtil.isContain(userId, addedUserIdsList.toArray(new String[0]))) {
                throw new IdentitySCIMException("Provided SCIM user Id: " + userId + " doesn't match with the "
                        + "userID obtained from user-store for the provided username: " + userId);
            }
        }
    }

    @Override
    public GroupsGetResponse listGroupsWithPost(SearchRequest searchRequest, Map<String, Boolean> requiredAttributes)
            throws BadRequestException, NotImplementedException, CharonException {

        return listGroupsWithGET(searchRequest.getFilter(), searchRequest.getStartIndex(), searchRequest.getCount(),
                searchRequest.getSortBy(), searchRequest.getSortOder(), searchRequest.getDomainName(),
                requiredAttributes);
    }

    private String getUserStoreDomainFromSP() throws IdentityApplicationManagementException {

        Object threadLocalSP = IdentityUtil.threadLocalProperties.get().get(SERVICE_PROVIDER);
        Object threadLocalSPTenantDomain = IdentityUtil.threadLocalProperties.get().get(SERVICE_PROVIDER_TENANT_DOMAIN);

        ServiceProvider serviceProvider = null;
        if (threadLocalSP instanceof String && threadLocalSPTenantDomain instanceof String) {
            serviceProvider = ApplicationManagementService.getInstance().getServiceProvider((String) threadLocalSP,
                    (String) threadLocalSPTenantDomain);
        } else {
            if (log.isDebugEnabled()) {
                log.debug("Thread Local SP or SP tenant domain is null. Checking for provisioning configurations in " +
                        "resident SP: " + IdentityProvisioningConstants.LOCAL_SP + " for tenantDomain: "
                        + this.tenantDomain);
            }
            serviceProvider = ApplicationManagementService.getInstance().getServiceProvider(
                    IdentityProvisioningConstants.LOCAL_SP, this.tenantDomain);
        }

        if (serviceProvider != null && log.isDebugEnabled()) {
            log.debug("Service provider found as: " + serviceProvider.getApplicationName()
                    + " when retrieving userstore domain.");
        }

        if (serviceProvider != null && serviceProvider.getInboundProvisioningConfig() != null &&
                !StringUtils.isBlank(serviceProvider.getInboundProvisioningConfig().getProvisioningUserStore())) {
            String userStoreDomain = serviceProvider.getInboundProvisioningConfig().getProvisioningUserStore();
            if (log.isDebugEnabled()) {
                log.debug("Userstore domain set to: " + userStoreDomain + " after retrieving info from service " +
                        "provider provisioning config: " + serviceProvider.getApplicationName());
            }
            return userStoreDomain;
        }
        return null;
    }

    /**
     * This method will return whether SCIM is enabled or not for a particular userStore. (from SCIMEnabled user
     * store property)
     *
     * @param userStoreName user store name
     * @return whether scim is enabled or not for the particular user store
     */
    private boolean isSCIMEnabled(String userStoreName) throws BadRequestException {

        UserStoreManager userStoreManager = carbonUM.getSecondaryUserStoreManager(userStoreName);
        if (userStoreManager == null) {
            throw new BadRequestException("Invalid user store name.");
        }else {
            try {
                return userStoreManager.isSCIMEnabled();
            } catch (UserStoreException e) {
                log.error("Error while evaluating isSCIMEnalbed for user store " + userStoreName, e);
            }
        }
        return false;
    }

    /**
     * get the specfied user from the store
     *
     * @param coreUser     User of the underlying user store.
     * @param claimURIList
     * @return
     * @throws CharonException
     */
    private User getSCIMUser(org.wso2.carbon.user.core.common.User coreUser, List<String> claimURIList,
                             Map<String, String> scimToLocalClaimsMap, Map<String, String> userClaimValues)
            throws CharonException, BadRequestException {

        User scimUser = null;

        String userStoreDomainName = coreUser.getUserStoreDomain();
        if (StringUtils.isNotBlank(userStoreDomainName) && !isSCIMEnabled(userStoreDomainName)) {
            throw new CharonException("Cannot get user through SCIM to user store. SCIM is not enabled for user store: "
                    + userStoreDomainName);
        }

        try {
            // TODO: If we can get the updated user claim values from the add user method, we don't need to do
            //  this call. Please check the status of the issue: https://github.com/wso2/product-is/issues/7160
            userClaimValues = carbonUM.getUserClaimValuesWithID(coreUser.getUserID(),
                    claimURIList.toArray(new String[0]), null);

            Map<String, String> attributes = SCIMCommonUtils.convertLocalToSCIMDialect(userClaimValues,
                    scimToLocalClaimsMap);

            if (!attributes.containsKey(SCIMConstants.CommonSchemaConstants.ID_URI)) {
                return scimUser;
            }

            // Skip simple type addresses claim because it is complex with sub types in the schema.
            attributes.remove(SCIMConstants.UserSchemaConstants.ADDRESSES_URI);

            List<String> groupsList = null;
            List<String> rolesList = null;
            if (IdentityUtil.isGroupsVsRolesSeparationImprovementsEnabled()) {
                // Get user groups from attributes.
                groupsList = getMultiValuedAttributeList(userStoreDomainName, attributes,
                        SCIMConstants.UserSchemaConstants.GROUP_URI);

                // Add userstore domain to the group names.
                groupsList = addDomainToNames(userStoreDomainName, groupsList);

                // Get user roles from attributes.
                if (CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME) {
                    rolesList = getMultiValuedAttributeList(userStoreDomainName, attributes,
                            SCIMConstants.UserSchemaConstants.ROLES_URI + "." + SCIMConstants.DEFAULT);
                }

                // Skip groups and roles claims because they are handled separately.
                filterAttributes(attributes, Arrays.asList(SCIMConstants.UserSchemaConstants.ROLES_URI, SCIMConstants.
                        UserSchemaConstants.GROUP_URI));
            } else {
                // Set groups.
                groupsList = new ArrayList<>(carbonUM.getRoleListOfUserWithID(coreUser.getUserID()));
                if (carbonUM.isRoleAndGroupSeparationEnabled()) {
                    // Remove roles, if the role and group separation feature is enabled.
                    groupsList.removeIf(SCIMCommonUtils::isHybridRole);

                    // Set roles.
                    rolesList = carbonUM.getHybridRoleListOfUser(coreUser.getUsername(), coreUser.getUserStoreDomain());
                }
            }

            //If primary login identifire is enabled, set the username value of scim response to that value.
            if (isLoginIdentifiersEnabled() && StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim())) {
                String primaryLoginIdentifier = userClaimValues.get(getPrimaryLoginIdentifierClaim());
                attributes.put(SCIMConstants.UserSchemaConstants.USER_NAME_URI, primaryLoginIdentifier);
            } else {
                // Add username with domain name.
                attributes.put(SCIMConstants.UserSchemaConstants.USER_NAME_URI, coreUser.getUsername());
            }

            // Location URI is not available for users who created from the mgt console also location URI is not
            // tenant aware, so need to update the location URI according to the tenant.
            String locationURI = SCIMCommonUtils
                    .getSCIMUserURL(attributes.get(SCIMConstants.CommonSchemaConstants.ID_URI));
            attributes.put(SCIMConstants.CommonSchemaConstants.LOCATION_URI, locationURI);

            if (!attributes.containsKey(SCIMConstants.CommonSchemaConstants.RESOURCE_TYPE_URI)) {
                attributes.put(SCIMConstants.CommonSchemaConstants.RESOURCE_TYPE_URI, SCIMConstants.USER);
            }

            Map<String, Group> groupMetaAttributesCache = new HashMap<>();

            // Construct the SCIM Object from the attributes.
            scimUser = (User) AttributeMapper.constructSCIMObjectFromAttributes(this, attributes, 1);

            // Add username with domain name.
            if (mandateDomainForUsernamesAndGroupNamesInResponse()) {
                //If primary login identifire is enabled, set the username value of scim response to that value.
                if (isLoginIdentifiersEnabled() && StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim())) {
                    String primaryLoginIdentifier = userClaimValues.get(getPrimaryLoginIdentifierClaim());
                    scimUser.setUserName(prependDomain(primaryLoginIdentifier));
                } else {
                    scimUser.setUserName(prependDomain(coreUser.getDomainQualifiedUsername()));
                }
            } else {
                if (isLoginIdentifiersEnabled() && StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim())) {
                    String primaryLoginIdentifier = userClaimValues.get(getPrimaryLoginIdentifierClaim());
                    scimUser.setUserName(primaryLoginIdentifier);
                } else {
                    scimUser.setUserName(coreUser.getDomainQualifiedUsername());
                }
            }

            // Add groups of user.
            for (String groupName : groupsList) {
                if (UserCoreUtil.isEveryoneRole(groupName, carbonUM.getRealmConfiguration())
                        || CarbonConstants.REGISTRY_ANONNYMOUS_ROLE_NAME.equalsIgnoreCase(groupName)) {
                    // Carbon specific roles do not possess SCIM info, hence skipping them.
                    continue;
                }
                Group groupObject = groupMetaAttributesCache.get(groupName);
                if (groupObject == null && !groupMetaAttributesCache.containsKey(groupName)) {
                    org.wso2.carbon.user.core.common.Group userGroup =
                            carbonUM.getGroupByGroupName(UserCoreUtil.addDomainToName(groupName,
                                    userStoreDomainName), null);
                    groupObject = buildGroup(userGroup);
                    groupMetaAttributesCache.put(groupName, groupObject);
                }
                if (groupObject != null && isFilteringEnhancementsEnabled()) {
                    groupObject.setDisplayName(prependDomain(groupName));
                }

                if (groupObject != null) { // can be null for non SCIM groups
                    scimUser.setGroup(null, groupObject);
                }
            }

            // Set the roles attribute if the role and group separation feature is enabled.
            if (carbonUM.isRoleAndGroupSeparationEnabled()) {
                setRolesOfUser(rolesList, groupMetaAttributesCache, coreUser, scimUser);
            }

        } catch (UserStoreException e) {
            throw resolveError(e, "Error in getting user information for user: " +
                    coreUser.getDomainQualifiedUsername());
        } catch (CharonException | NotFoundException | IdentitySCIMException |
                BadRequestException e) {
            throw new CharonException("Error in getting user information for user: " +
                    coreUser.getDomainQualifiedUsername(), e);
        }

        return scimUser;
    }

    private List<String> getMultiValuedAttributeList(String userStoreDomainName, Map<String, String> attributes,
                                                     String claimURI) {

        String multiValuedAttribute = attributes.get(claimURI);

        List<String> multiValuedAttributeList = new ArrayList<>();
        if (StringUtils.isNotBlank(multiValuedAttribute)) {
            String multiValuedAttributeSeparator = getMultivaluedAttributeSeparator(userStoreDomainName);
            multiValuedAttributeList = Arrays.asList(multiValuedAttribute.split(multiValuedAttributeSeparator));
        }
        return multiValuedAttributeList;
    }

    /**
     * get the specified user from the store
     *
     * @param users                Set of users.
     * @param claimURIList         Requested claim list.
     * @param scimToLocalClaimsMap SCIM to local claims mappings.
     * @param requiredAttributes   Attributes required.
     * @return Array of SCIM User
     * @throws CharonException CharonException
     */
    private Set<User> getSCIMUsers(Set<org.wso2.carbon.user.core.common.User> users, List<String> claimURIList,
                                   Map<String, String> scimToLocalClaimsMap, Map<String, Boolean> requiredAttributes)
            throws CharonException, BadRequestException {

        List<User> scimUsers = new ArrayList<>();

        //obtain user claim values
        List<UniqueIDUserClaimSearchEntry> searchEntries;
        Map<String, List<String>> usersRoles = new HashMap<>();

        try {
            searchEntries = carbonUM.getUsersClaimValuesWithID(users
                    .stream()
                    .map(org.wso2.carbon.user.core.common.User::getUserID)
                    .collect(Collectors.toList()), claimURIList, null);
            if (isGroupsAttributeRequired(requiredAttributes)) {
                if (IdentityUtil.isGroupsVsRolesSeparationImprovementsEnabled()) {
                    usersRoles = searchEntries.stream().map(userClaimSearchEntry -> {
                        String userID = userClaimSearchEntry.getUser().getUserID();
                        List<String> groupsList = getGroups(userClaimSearchEntry);
                        return new AbstractMap.SimpleEntry<>(userID, groupsList);
                    }).collect(Collectors.toMap(AbstractMap.SimpleEntry::getKey, AbstractMap.SimpleEntry::getValue));
                } else {
                    usersRoles = carbonUM.getRoleListOfUsersWithID(users
                            .stream()
                            .map(org.wso2.carbon.user.core.common.User::getUserID)
                            .collect(Collectors.toList()));
                }
            }
        } catch (org.wso2.carbon.user.core.UserStoreException e) {
            String errorMsg = "Error occurred while retrieving SCIM user information";
            throw resolveError(e, errorMsg);
        }

        Map<String, Group> groupMetaAttributesCache = new HashMap<>();

        for (org.wso2.carbon.user.core.common.User user : users) {
            String userStoreDomainName = user.getUserStoreDomain();
            if (isSCIMEnabled(userStoreDomainName)) {
                if (log.isDebugEnabled()) {
                    log.debug("SCIM is enabled for the user-store domain : " + userStoreDomainName + ". " +
                            "Including user : " + user.getUsername() + " in the response.");
                }
                User scimUser;
                Map<String, String> userClaimValues = new HashMap<>();
                for (UniqueIDUserClaimSearchEntry entry : searchEntries) {
                    if (entry.getUser() != null && StringUtils.isNotBlank(entry.getUser().getUserID())
                            && entry.getUser().getUserID().equals(user.getUserID())) {
                        userClaimValues = entry.getClaims();
                    }
                }
                Map<String, String> attributes;
                try {
                    attributes = SCIMCommonUtils.convertLocalToSCIMDialect(userClaimValues, scimToLocalClaimsMap);
                } catch (UserStoreException e) {
                    throw resolveError(e, "Error in converting local claims to SCIM dialect for user: "
                            + maskIfRequired(user.getUsername()));
                }

                try {
                    if (!attributes.containsKey(SCIMConstants.CommonSchemaConstants.ID_URI)) {
                        if (log.isDebugEnabled()) {
                            log.debug(String.format("Skipping adding user %s with id %s as attribute %s is not " +
                                            "available.", user.getFullQualifiedUsername(), user.getUserID(),
                                    SCIMConstants.CommonSchemaConstants.ID_URI));
                        }
                        continue;
                    }
                    //skip simple type addresses claim because it is complex with sub types in the schema
                    if (attributes.containsKey(SCIMConstants.UserSchemaConstants.ADDRESSES_URI)) {
                        attributes.remove(SCIMConstants.UserSchemaConstants.ADDRESSES_URI);
                    }

                    if (IdentityUtil.isGroupsVsRolesSeparationImprovementsEnabled()) {
                        filterAttributes(attributes, Arrays.asList(SCIMConstants.UserSchemaConstants.ROLES_URI,
                                SCIMConstants.UserSchemaConstants.GROUP_URI));
                    }

                    // Location URI is not available for users who created from the mgt console also location URI is not
                    // tenant aware, so need to update the location URI according to the tenant.
                    String locationURI = SCIMCommonUtils
                            .getSCIMUserURL(attributes.get(SCIMConstants.CommonSchemaConstants.ID_URI));
                    attributes.put(SCIMConstants.CommonSchemaConstants.LOCATION_URI, locationURI);

                    if (!attributes.containsKey(SCIMConstants.CommonSchemaConstants.RESOURCE_TYPE_URI)) {
                        attributes.put(SCIMConstants.CommonSchemaConstants.RESOURCE_TYPE_URI, SCIMConstants.USER);
                    }

                    // Add username with domain name
                    if (mandateDomainForUsernamesAndGroupNamesInResponse()) {
                        setUserNameWithDomain(userClaimValues, attributes, user);
                    } else {
                        if (isLoginIdentifiersEnabled() && StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim())) {
                            String primaryLoginIdentifier = userClaimValues.get(getPrimaryLoginIdentifierClaim());
                            if (StringUtils.isNotBlank(primaryLoginIdentifier)) {
                                attributes.put(SCIMConstants.UserSchemaConstants.USER_NAME_URI,
                                        primaryLoginIdentifier);
                            } else {
                                attributes.put(SCIMConstants.UserSchemaConstants.USER_NAME_URI,
                                        user.getDomainQualifiedUsername());
                            }

                        } else {
                            attributes.put(SCIMConstants.UserSchemaConstants.USER_NAME_URI,
                                    user.getDomainQualifiedUsername());
                        }
                    }

                    //construct the SCIM Object from the attributes
                    scimUser = (User) AttributeMapper.constructSCIMObjectFromAttributes(this, attributes, 1);

                    if (isGroupsAttributeRequired(requiredAttributes)) {

                        // Get groups of user and add it as groups attribute.
                        List<String> roleList = usersRoles.get(user.getUserID());
                        List<String> groupsList = new ArrayList<>();
                        if (isNotEmpty(roleList)) {
                            groupsList = new ArrayList<>(roleList);
                        } else {
                            if (log.isDebugEnabled()) {
                                log.debug(String.format("Roles not found for user %s with id %s .",
                                        user.getFullQualifiedUsername(), user.getUserID()));
                            }
                        }

                        if (!IdentityUtil.isGroupsVsRolesSeparationImprovementsEnabled()) {
                            if (carbonUM.isRoleAndGroupSeparationEnabled()) {
                                // Remove roles, if the role and group separation feature is enabled.
                                groupsList.removeIf(SCIMCommonUtils::isHybridRole);
                            }
                        }

                        for (String group : groupsList) {
                            if (UserCoreUtil.isEveryoneRole(group, carbonUM.getRealmConfiguration())
                                    || CarbonConstants.REGISTRY_ANONNYMOUS_ROLE_NAME.equalsIgnoreCase(group)) {
                                // Carbon specific roles do not possess SCIM info, hence skipping them.
                                continue;
                            }

                            Group groupObject = groupMetaAttributesCache.get(group);
                            if (groupObject == null && !groupMetaAttributesCache.containsKey(group)) {
                                org.wso2.carbon.user.core.common.Group userGroup =
                                        carbonUM.getGroupByGroupName(UserCoreUtil.addDomainToName(group,
                                                userStoreDomainName), null);
                                groupObject = buildGroup(userGroup);
                                groupMetaAttributesCache.put(group, groupObject);
                            }
                            if (groupObject != null && isFilteringEnhancementsEnabled()) {
                                groupObject.setDisplayName(prependDomain(group));
                            }
                            if (groupObject != null) { // Can be null for non SCIM groups.
                                scimUser.setGroup(null, groupObject);
                            }
                        }
                    }

                    // Set the roles attribute if the the role and group separation feature is enabled.
                    if (IdentityUtil.isGroupsVsRolesSeparationImprovementsEnabled()) {
                        List<String> rolesList = getRoles(searchEntries, user);
                        setRolesOfUser(rolesList, groupMetaAttributesCache, user, scimUser);
                    } else if (carbonUM.isRoleAndGroupSeparationEnabled()) {
                        List<String> rolesList = carbonUM.getHybridRoleListOfUser(user.getUsername(),
                                user.getUserStoreDomain());
                        setRolesOfUser(rolesList, groupMetaAttributesCache, user, scimUser);
                    }

                } catch (UserStoreException e) {
                    throw resolveError(e, "Error in getting user information for user: " +
                            maskIfRequired(user.getUsername()));
                } catch (CharonException | NotFoundException | IdentitySCIMException | BadRequestException e) {
                    throw new CharonException("Error in getting user information for user: " +
                            maskIfRequired(user.getUsername()), e);
                }

                if (scimUser != null) {
                    scimUsers.add(scimUser);
                }
            } else {
                if (log.isDebugEnabled()) {
                    log.debug("SCIM is disabled for the user-store domain : " + userStoreDomainName + ". " +
                            "Hence user : " + user.getUsername() + " in this domain is excluded in the response.");
                }
            }
        }
        if (removeDuplicateUsersInUsersResponseEnabled) {
            TreeSet<User> scimUserSet = new TreeSet<>(Comparator.comparing(User::getUsername));
            scimUserSet.addAll(scimUsers);
            return scimUserSet;
        }
        Set<User> scimUserSet = new LinkedHashSet<>();
        scimUserSet.addAll(scimUsers);
        return scimUserSet;
    }

    private void setRolesOfUser(List<String> rolesOfUser, Map<String, Group> groupMetaAttributesCache,
                                 org.wso2.carbon.user.core.common.User user,
                                User scimUser) throws org.wso2.carbon.user.core.UserStoreException, CharonException,
            IdentitySCIMException, BadRequestException {

        // Add roles of user.
        if (CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME) {
            for (String roleName : rolesOfUser) {
                if (CarbonConstants.REGISTRY_ANONNYMOUS_ROLE_NAME.equalsIgnoreCase(roleName)) {
                    // Carbon specific roles do not possess SCIM info, hence skipping them.
                    continue;
                }

                Group groupObject = groupMetaAttributesCache.get(roleName);
                if (groupObject == null && !groupMetaAttributesCache.containsKey(roleName)) {
                    /*
                     * Here getGroupOnlyWithMetaAttributes used to get role names. Group attributes will be retrieved
                     * from the userstore.
                     */
                    groupObject = getGroupOnlyWithMetaAttributes(roleName);
                    groupMetaAttributesCache.put(roleName, groupObject);
                }

                Role role = new Role();
                role.setDisplayName(removeInternalDomain(groupObject.getDisplayName()));
                role.setId(groupObject.getId());
                String location = SCIMCommonUtils.getSCIMRoleURL(groupObject.getId());
                role.setLocation(location);
                scimUser.setRole(role);
            }
        } else {
            try {
                List<RoleBasicInfo> roles = SCIMCommonComponentHolder.getRoleManagementServiceV2()
                        .getRoleListOfUser(user.getUserID(), tenantDomain);
                for (RoleBasicInfo roleBasicInfo : roles) {
                    RoleV2 role = new RoleV2();
                    role.setDisplayName(roleBasicInfo.getName());
                    role.setId(roleBasicInfo.getId());
                    String location = SCIMCommonUtils.getDefaultSCIMRoleURL(roleBasicInfo.getId());
                    role.setLocation(location);
                    role.setAudience(roleBasicInfo.getAudienceId(), roleBasicInfo.getAudienceName(),
                            roleBasicInfo.getAudience());
                    scimUser.setRoleV2(role);
                }
            } catch (IdentityRoleManagementException e) {
                if (log.isDebugEnabled()) {
                    log.debug("Failed to retrieve roles for user : " + user.getUserID(), e);
                }
            }
        }
    }

    /**
     * Get group with only meta attributes.
     *
     * @param groupName
     * @return
     * @throws CharonException
     * @throws IdentitySCIMException
     * @throws org.wso2.carbon.user.core.UserStoreException
     */
    private Group getGroupOnlyWithMetaAttributes(String groupName) throws CharonException, IdentitySCIMException,
            org.wso2.carbon.user.core.UserStoreException, BadRequestException {
        //get other group attributes and set.
        Group group = new Group();
        group.setDisplayName(groupName);
        SCIMGroupHandler groupHandler = new SCIMGroupHandler(carbonUM.getTenantId());
        return groupHandler.getGroupWithAttributes(group, groupName);
    }

    /**
     * returns whether particular user store domain is application or internal.
     *
     * @param userstoreDomain user store domain
     * @return whether passed domain name is "internal" or "application"
     */
    private boolean isInternalOrApplicationGroup(String userstoreDomain) {

        return StringUtils.isNotBlank(userstoreDomain) &&
                (SCIMCommonConstants.APPLICATION_DOMAIN.equalsIgnoreCase(userstoreDomain) ||
                        SCIMCommonConstants.INTERNAL_DOMAIN.equalsIgnoreCase(userstoreDomain));
    }

    private boolean isNotInternalOrApplicationGroup(String userStoreDomain) {

        return !isInternalOrApplicationGroup(userStoreDomain);
    }

    /**
     * This is used to add domain name to the members of a group
     *
     * @param group
     * @param userStoreDomain
     * @return
     * @throws CharonException, BadRequestException
     */
    private void appendDomainToMembers(Group group, String userStoreDomain) throws CharonException,
            BadRequestException {

        if (StringUtils.isBlank(userStoreDomain) || CollectionUtils.isEmpty(group.getMembers())) {
            return;
        }

        if (group.isAttributeExist(SCIMConstants.GroupSchemaConstants.MEMBERS)) {
            MultiValuedAttribute members = (MultiValuedAttribute) group.getAttributeList().get(
                    SCIMConstants.GroupSchemaConstants.MEMBERS);
            List<Attribute> attributeValues = members.getAttributeValues();

            if (attributeValues != null && !attributeValues.isEmpty()) {
                for (Attribute attributeValue : attributeValues) {
                    SimpleAttribute displayNameAttribute = (SimpleAttribute) attributeValue.getSubAttribute(
                            SCIMConstants.CommonSchemaConstants.DISPLAY);
                    if (displayNameAttribute == null) {
                        throw new BadRequestException("Display name attribute of a member is empty while adding to " +
                                "the group: " + group.getDisplayName());
                    }
                    String displayName =
                            AttributeUtil.getStringValueOfAttribute(displayNameAttribute.getValue(),
                                    displayNameAttribute.getType());
                    displayNameAttribute.setValue(IdentityUtil.addDomainToName(
                            UserCoreUtil.removeDomainFromName(displayName), userStoreDomain));
                }
            }
        }
    }

    private Group doGetGroupWithGroupId(String groupId, boolean excludeMembers, boolean excludeRoles)
            throws CharonException, org.wso2.carbon.user.core.UserStoreException, IdentitySCIMException,
            BadRequestException {

        // Requested attributes are handled from Charon. Therefore we can retrieve the group with meta.
        org.wso2.carbon.user.core.common.Group retrievedGroup =
                carbonUM.getGroup(groupId, null);
        // Validate the group group retrieved from the user core.
        if (retrievedGroup == null || StringUtils.isBlank(retrievedGroup.getGroupName())) {
            if (log.isDebugEnabled()) {
                log.debug("Could not find a valid group for the given ID: " + groupId);
            }
            return null;
        }
        String userStoreDomainName = retrievedGroup.getUserStoreDomain();
        if (!isInternalOrApplicationGroup(userStoreDomainName) && StringUtils.isNotBlank(userStoreDomainName) &&
                !isSCIMEnabled(userStoreDomainName)) {
            throw new CharonException("Cannot retrieve group through scim to user store. SCIM is not " +
                    "enabled for user store " + userStoreDomainName);
        }
        // Build the response group object with the group returned from the user core.
        Group group = buildGroup(retrievedGroup);
        if (!excludeMembers) {
            // Add users from the user store who has the given group.
            addUsersToTheGroup(group);
        }
        if (!excludeRoles) {
            // Set roles of the group.
            setGroupRoles(group);
        }

        return group;
    }

    private Group doGetGroup(String groupName, boolean excludeMembers, boolean excludeRoles)
            throws CharonException, org.wso2.carbon.user.core.UserStoreException, IdentitySCIMException,
            BadRequestException {

        String userStoreDomainName = IdentityUtil.extractDomainFromName(groupName);
        if (!isInternalOrApplicationGroup(userStoreDomainName) && StringUtils.isNotBlank(userStoreDomainName) &&
                !isSCIMEnabled(userStoreDomainName)) {
            throw new CharonException("Cannot retrieve group through scim to user store " + ". SCIM is not " +
                    "enabled for user store " + userStoreDomainName);
        }
        // Requested attributes are handled from Charon. Therefore we can retrieve the group with meta.
        org.wso2.carbon.user.core.common.Group retrievedGroup =
                carbonUM.getGroupByGroupName(groupName, null);
        if (retrievedGroup == null) {
            throw new org.wso2.carbon.user.core.UserStoreException("No group found with the name: " + groupName);
        }
        Group group = buildGroup(retrievedGroup);
        if (!excludeMembers) {
            // Add users from the user store who has the given group.
            addUsersToTheGroup(group);
        }
        if (!excludeRoles) {
            // Set roles of the group.
            setGroupRoles(group);
        }
        return group;
    }

    /**
     * Add the users for the group who has assigned to the provided group.
     *
     * @param group Group.
     * @throws org.wso2.carbon.user.core.UserStoreException If an error occurred while adding users.
     * @throws CharonException                              If an error occurred while adding users.
     * @throws BadRequestException                          If an error occurred while adding users.
     */
    private void addUsersToTheGroup(Group group) throws org.wso2.carbon.user.core.UserStoreException,
            CharonException, BadRequestException {

        String groupName = group.getDisplayName();
        List<org.wso2.carbon.user.core.common.User> coreUsers = carbonUM.getUserListOfRoleWithID(groupName);

        // Get the ids of the users and set them in the group with id + display name.
        if (coreUsers != null && coreUsers.size() != 0) {
            for (org.wso2.carbon.user.core.common.User coreUser : coreUsers) {
                String userId = coreUser.getUserID();
                String userName;
                String primaryLoginIdentifier;
                if (isLoginIdentifiersEnabled() && StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim()) &&
                        StringUtils.isNotBlank(primaryLoginIdentifier = carbonUM.getUserClaimValue(
                                coreUser.getUsername(), getPrimaryLoginIdentifierClaim(), null))) {
                    userName = getDomainQualifiedUsername(primaryLoginIdentifier, coreUser);
                } else {
                    userName = coreUser.getDomainQualifiedUsername();
                }
                if (mandateDomainForUsernamesAndGroupNamesInResponse()) {
                    if (isLoginIdentifiersEnabled() && StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim()) &&
                            StringUtils.isNotBlank(primaryLoginIdentifier = carbonUM.getUserClaimValue(
                                    coreUser.getUsername(), getPrimaryLoginIdentifierClaim(), null))) {
                        userName = prependDomain(primaryLoginIdentifier);
                    } else {
                        userName = prependDomain(userName);
                    }
                }
                String locationURI = SCIMCommonUtils.getSCIMUserURL(userId);
                User user = new User();
                user.setUserName(userName);
                user.setId(userId);
                user.setLocation(locationURI);
                group.setMember(user);
            }
        }
    }

    /**
     * Set roles for the given group.
     *
     * @param group Group object.
     * @throws org.wso2.carbon.user.core.UserStoreException If an error occurred while setting roles.
     * @throws CharonException                              If an error occurred while setting roles.
     * @throws IdentitySCIMException                        If an error occurred while setting roles.
     * @throws BadRequestException                          If an error occurred while setting roles.
     */
    private void setGroupRoles(Group group) throws org.wso2.carbon.user.core.UserStoreException,
            CharonException, IdentitySCIMException, BadRequestException {

        String groupName = group.getDisplayName();
        Map<String, Group> groupMetaAttributesCache = new HashMap<>();
        if (CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME) {
            List<String> rolesOfGroup = carbonUM.getHybridRoleListOfGroup(UserCoreUtil.removeDomainFromName(groupName),
                    UserCoreUtil.extractDomainFromName(groupName));
            // Add roles of group.
            for (String roleName : rolesOfGroup) {
                if (CarbonConstants.REGISTRY_ANONNYMOUS_ROLE_NAME.equalsIgnoreCase(roleName)) {
                    // Carbon specific roles do not possess SCIM info, hence skipping them.
                    continue;
                }

                Group groupObject = groupMetaAttributesCache.get(roleName);
                if (groupObject == null && !groupMetaAttributesCache.containsKey(roleName)) {
                    /*
                     * Here getGroupOnlyWithMetaAttributes used to get role names. Group attributes will be retrieved
                     * from the userstore.
                     */
                    groupObject = getGroupOnlyWithMetaAttributes(roleName);
                    groupMetaAttributesCache.put(roleName, groupObject);
                }

                Role role = new Role();
                role.setDisplayName(removeInternalDomain(groupObject.getDisplayName()));
                role.setId(groupObject.getId());
                String location = SCIMCommonUtils.getSCIMRoleURL(groupObject.getId());
                role.setLocation(location);
                group.setRole(role);
            }
        } else {
            try {
                List<String> groups = new ArrayList<>();
                groups.add(group.getId());
                List<RoleBasicInfo> roles = SCIMCommonComponentHolder.getRoleManagementServiceV2()
                        .getRoleListOfGroups(groups, tenantDomain);
                for (RoleBasicInfo roleBasicInfo : roles) {
                    RoleV2 role = new RoleV2();
                    role.setDisplayName(roleBasicInfo.getName());
                    role.setId(roleBasicInfo.getId());
                    String location = SCIMCommonUtils.getDefaultSCIMRoleURL(roleBasicInfo.getId());
                    role.setLocation(location);
                    role.setAudience(roleBasicInfo.getAudienceId(), roleBasicInfo.getAudienceName(),
                            roleBasicInfo.getAudience());
                    group.setRoleV2(role);
                }
            } catch (IdentityRoleManagementException e) {
                if (log.isDebugEnabled()) {
                    log.debug("Failed to retrieve roles for group : " + group.getId(), e);
                }
            }
        }
    }

    private String getDomainQualifiedUsername(String username, org.wso2.carbon.user.core.common.User coreuser) {

        return UserCoreUtil.addDomainToName(username, coreuser.getUserStoreDomain());
    }

    /**
     * This is used to add domain name to the members of a group
     *
     * @param group
     * @param userStoreDomain
     * @return
     * @throws CharonException
     */
    private Group addDomainToUserMembers(Group group, String userStoreDomain) throws CharonException {

        List<Object> membersId = group.getMembers();

        if (StringUtils.isBlank(userStoreDomain) || membersId == null || membersId.isEmpty()) {
            return group;
        }

        if (group.isAttributeExist(SCIMConstants.GroupSchemaConstants.MEMBERS)) {
            MultiValuedAttribute members = (MultiValuedAttribute) group.getAttributeList().get(
                    SCIMConstants.GroupSchemaConstants.MEMBERS);
            List<Attribute> attributeValues = members.getAttributeValues();

            if (attributeValues != null && !attributeValues.isEmpty()) {
                for (Attribute attributeValue : attributeValues) {
                    SimpleAttribute displayNameAttribute = (SimpleAttribute) attributeValue.getSubAttribute(
                            SCIMConstants.CommonSchemaConstants.DISPLAY);
                    String displayName =
                            AttributeUtil.getStringValueOfAttribute(displayNameAttribute.getValue(),
                                    displayNameAttribute.getType());
                    displayNameAttribute.setValue(IdentityUtil.addDomainToName(
                            UserCoreUtil.removeDomainFromName(displayName), userStoreDomain));
                }
            }
        }
        return group;
    }

    private List<String> getMappedClaimList(Map<String, Boolean> requiredAttributes) {

        ArrayList<String> claimsList = new ArrayList<>();

        for (Map.Entry<String, Boolean> claim : requiredAttributes.entrySet()) {
            if (claim.getValue().equals(true)) {

            } else {
                claimsList.add(claim.getKey());
            }
        }

        return claimsList;
    }

    /**
     * This returns the only required attributes for value querying
     *
     * @param claimURIList
     * @param requiredAttributes
     * @return
     */
    private List<String> getOnlyRequiredClaims(Set<String> claimURIList, Map<String, Boolean> requiredAttributes) {

        List<String> requiredClaimList = new ArrayList<>();
        for (Map.Entry<String, Boolean> requiredClaim : requiredAttributes.entrySet()) {
            if (requiredClaim.getValue()) {
                if (claimURIList.contains(requiredClaim.getKey())) {
                    requiredClaimList.add(requiredClaim.getKey());
                } else {
                    String[] parts = requiredClaim.getKey().split("[.]");
                    for (String claim : claimURIList) {
                        if (parts.length == 3) {
                            if (claim.contains(parts[0] + "." + parts[1])) {
                                if (!requiredClaimList.contains(claim)) {
                                    requiredClaimList.add(claim);
                                }
                            }
                        } else if (parts.length == 2) {
                            if (claim.contains(parts[0])) {
                                if (!requiredClaimList.contains(claim)) {
                                    requiredClaimList.add(claim);
                                }
                            }
                        }

                    }
                }
            } else {
                if (!requiredClaimList.contains(requiredClaim.getKey())) {
                    requiredClaimList.add(requiredClaim.getKey());
                }
            }
        }
        return requiredClaimList;
    }

    /**
     * Paginate a list of users names according to a given offset and a count.
     *
     * @param users  A list of unpaginated users.
     * @param limit  The total number of results required (ZERO will return all the users).
     * @param offset The starting index of the count (limit).
     * @return A list of paginated users
     */
    private Set<org.wso2.carbon.user.core.common.User> paginateUsers(Set<org.wso2.carbon.user.core.common.User> users,
                                                                     int limit, int offset) {

        // If the results are empty, an empty list should be returned.
        if (users == null) {
            if (removeDuplicateUsersInUsersResponseEnabled) {
                return new TreeSet<>(
                        Comparator.comparing(org.wso2.carbon.user.core.common.User::getFullQualifiedUsername));
            }
            return new LinkedHashSet<>();
        }

        AbstractSet<org.wso2.carbon.user.core.common.User> sortedSet;

        if (removeDuplicateUsersInUsersResponseEnabled) {
            if (!(users instanceof TreeSet)) {
                sortedSet = new TreeSet<>(
                        Comparator.comparing(org.wso2.carbon.user.core.common.User::getFullQualifiedUsername));
                sortedSet.addAll(users);
            } else {
                sortedSet = (TreeSet<org.wso2.carbon.user.core.common.User>) users;
            }
        } else {
            if (!(users instanceof LinkedHashSet)) {
                sortedSet = new LinkedHashSet<>();
                sortedSet.addAll(users);
            } else {
                sortedSet = (AbstractSet<org.wso2.carbon.user.core.common.User>) users;
            }
        }

        // Validate offset value.
        if (offset <= 0) {
            offset = 1;
        }

        // If the results are less than the offset, return an empty user list.
        if (offset > sortedSet.size()) {
            if (removeDuplicateUsersInUsersResponseEnabled) {
                return new TreeSet<>(
                        Comparator.comparing(org.wso2.carbon.user.core.common.User::getFullQualifiedUsername));
            }
            return new LinkedHashSet<>();
        }

        // If the limit is zero, all the users needs to be returned after verifying the offset.
        if (limit <= 0) {
            if (offset == 1) {

                // This is to support backward compatibility.
                return users;
            } else {
                AbstractSet<org.wso2.carbon.user.core.common.User>  usersSorted = new TreeSet<>(
                        Comparator.comparing(org.wso2.carbon.user.core.common.User::getFullQualifiedUsername));
                usersSorted.addAll(new ArrayList<>(sortedSet).subList(offset - 1, sortedSet.size()));
                return usersSorted;
            }
        } else {
            // If users.length > limit + offset, then return only the users bounded by the offset and the limit.
            AbstractSet<org.wso2.carbon.user.core.common.User>  usersSorted = new TreeSet<>(
                    Comparator.comparing(org.wso2.carbon.user.core.common.User::getFullQualifiedUsername));
            if (Integer.MAX_VALUE != limit && users.size() > limit + offset) {
                usersSorted.addAll(new ArrayList<>(sortedSet).subList(offset - 1, limit + offset - 1));
            } else {
                // Return all the users from the offset.
                usersSorted.addAll(new ArrayList<>(sortedSet).subList(offset - 1, sortedSet.size()));
            }
            return usersSorted;
        }
    }

    /**
     * Check whether the filtering is supported.
     *
     * @param filterOperation Operator to be used for filtering
     * @return boolean to check whether operator is supported
     */
    private boolean isFilteringNotSupported(String filterOperation) {

        return !filterOperation.equalsIgnoreCase(SCIMCommonConstants.EQ) && !filterOperation
                .equalsIgnoreCase(SCIMCommonConstants.CO) && !filterOperation.equalsIgnoreCase(SCIMCommonConstants.SW)
                && !filterOperation.equalsIgnoreCase(SCIMCommonConstants.EW)
                && !filterOperation.equalsIgnoreCase(SCIMCommonConstants.GE)
                && !filterOperation.equalsIgnoreCase(SCIMCommonConstants.LE)
                && !filterOperation.equalsIgnoreCase(SCIMCommonConstants.NE);
    }

    private Set<org.wso2.carbon.user.core.common.User> getUserListOfRoles(List<String> roleNames)
            throws org.wso2.carbon.user.core.UserStoreException {

        Set<org.wso2.carbon.user.core.common.User> users = new HashSet<>();
        if (roleNames != null) {
            for (String roleName : roleNames) {
                users.addAll(new HashSet<>(carbonUM.getUserListOfRoleWithID(roleName)));
            }
        }
        return users;
    }

    private Set<org.wso2.carbon.user.core.common.User> getUserListOfGroups(List<String> groupNames)
            throws org.wso2.carbon.user.core.UserStoreException {

        Set<org.wso2.carbon.user.core.common.User> users = new HashSet<>();
        if (groupNames != null) {
            for (String groupName : groupNames) {
                users.addAll(new HashSet<>(carbonUM.getUserListOfGroupWithID(groupName)));
            }
        }
        return users;
    }

    /**
     * Get the search value after appending the delimiters according to the attribute name to be filtered.
     *
     * @param attributeName   Filter attribute name
     * @param filterOperation Operator value
     * @param attributeValue  Search value
     * @param delimiter       Filter delimiter based on search type
     * @return Search attribute
     */
    private String getSearchAttribute(String attributeName, String filterOperation, String attributeValue,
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
     * @param attributeName   Filter attribute name
     * @param filterOperation Operator value
     * @param attributeValue  Filter attribute value
     * @param delimiter       Filter delimiter based on search type
     * @return Search attribute value
     */
    private String createSearchValueForCoOperation(String attributeName, String filterOperation, String attributeValue,
                                                   String delimiter) {

        // For attributes which support domain embedding, create search value by appending the delimiter after
        // the domain separator.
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
     * Create search value for EW operation.
     *
     * @param attributeName   Filter attribute name
     * @param filterOperation Operator value
     * @param attributeValue  Filter attribute value
     * @param delimiter       Filter delimiter based on search type
     * @return Search attribute value
     */
    private String createSearchValueForEwOperation(String attributeName, String filterOperation, String attributeValue,
                                                   String delimiter) {

        // For attributes which support domain embedding, create search value by appending the delimiter after
        // the domain separator.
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
     * Create search value for CO and EW operations when domain is detected in the filter attribute value.
     *
     * @param attributeName   Filter attribute name
     * @param filterOperation Operator value
     * @param attributeValue  Search value
     * @param delimiter       Filter delimiter based on search type
     * @param attributeItems  Extracted domain and filter value
     * @return Search attribute value
     */
    private String createSearchValueWithDomainForCoEwOperations(String attributeName, String filterOperation,
                                                                String attributeValue, String delimiter,
                                                                String[] attributeItems) {

        String searchAttribute;
        if (log.isDebugEnabled()) {
            log.debug(String.format(
                    "Domain detected in attribute value: %s for filter attribute: %s for " + "filter operation: %s.",
                    attributeValue, attributeName, filterOperation));
        }
        if (filterOperation.equalsIgnoreCase(SCIMCommonConstants.EW)) {
            searchAttribute = attributeItems[0] + CarbonConstants.DOMAIN_SEPARATOR + delimiter + attributeItems[1];
        } else if (filterOperation.equalsIgnoreCase(SCIMCommonConstants.CO)) {
            searchAttribute =
                    attributeItems[0] + CarbonConstants.DOMAIN_SEPARATOR + delimiter + attributeItems[1] + delimiter;
        } else {
            if (log.isDebugEnabled()) {
                log.debug(String.format("Filter operation: %s is not supported by method "
                        + "createSearchValueWithDomainForCoEwOperations to create a search value."));
            }
            searchAttribute = attributeValue;
        }
        if (log.isDebugEnabled()) {
            log.debug(
                    String.format("Search attribute value : %s is created for operation: %s created with domain : %s ",
                            searchAttribute, filterOperation, attributeItems[0]));
        }
        return searchAttribute;
    }

    /**
     * Check whether the filter attribute support filtering with the domain embedded in the attribute value.
     *
     * @param attributeName Attribute to filter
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
     * Get list of roles that matches the search criteria.
     *
     * @param attributeName   Filter attribute name
     * @param filterOperation Operator value
     * @param attributeValue  Search value
     * @return List of role names
     * @throws org.wso2.carbon.user.core.UserStoreException Error getting roleNames.
     */
    private List<String> getRoleNames(String attributeName, String filterOperation, String attributeValue)
            throws org.wso2.carbon.user.core.UserStoreException {

        String searchAttribute;
        // If the attributeValue has the delimiter already, the prior methods have build the searchAttribute value.
        if (attributeValue.contains(FILTERING_DELIMITER)) {
            searchAttribute = attributeValue;
        } else {
            searchAttribute = getSearchAttribute(attributeName, filterOperation, attributeValue,
                    FILTERING_DELIMITER);
        }
        if (log.isDebugEnabled()) {
            log.debug(String.format("Filtering roleNames from search attribute: %s", searchAttribute));
        }
        String domain = SCIMCommonUtils.extractDomain(attributeValue);
        // Extract domain from attribute value.
        if (isInternalOrApplicationGroup(domain)) {
            return filterHybridRoles(domain, searchAttribute);
        } else if (StringUtils.isEmpty(domain)) {
            // When domain is empty filter through all the domains.
            return Arrays.asList(carbonUM.getRoleNames(searchAttribute, MAX_ITEM_LIMIT_UNLIMITED, false, true, true));
        } else {
            return Arrays.asList(carbonUM.getRoleNames(searchAttribute, MAX_ITEM_LIMIT_UNLIMITED, true, true, true));
        }
    }

    /**
     * Get list of user that matches the search criteria.
     *
     * @param attributeName   Field name for search
     * @param filterOperation Operator
     * @param attributeValue  Search value
     * @return List of users
     * @throws org.wso2.carbon.user.core.UserStoreException
     */
    private Set<org.wso2.carbon.user.core.common.User> getUserNames(String attributeName, String filterOperation,
                                                                    String attributeValue)
            throws org.wso2.carbon.user.core.UserStoreException {

        String searchAttribute;
        // If the attributeValue has the delimiter already, the prior methods have build the searchAttribute value.
        if (attributeValue.contains(FILTERING_DELIMITER)) {
            searchAttribute = attributeValue;
        } else {
            searchAttribute = getSearchAttribute(attributeName, filterOperation, attributeValue,
                    FILTERING_DELIMITER);
        }
        String attributeNameInLocalDialect;
        // If primary login identifier is enabled, use that as the corresponding local claim for SCIM username
        // attribute.
        if (SCIMConstants.UserSchemaConstants.USER_NAME_URI.equals(attributeName) && isLoginIdentifiersEnabled() &&
                StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim())) {
            attributeNameInLocalDialect = getPrimaryLoginIdentifierClaim();
        } else {
            attributeNameInLocalDialect = SCIMCommonUtils.getSCIMtoLocalMappings().get(attributeName);
        }
        if (StringUtils.isBlank(attributeNameInLocalDialect)) {
            attributeNameInLocalDialect = attributeName;
        }
        if (log.isDebugEnabled()) {
            log.debug(String.format("Filtering userNames from search attribute: %s", searchAttribute));
        }

        return new HashSet<>(carbonUM.getUserListWithID(attributeNameInLocalDialect, searchAttribute,
                UserCoreConstants.DEFAULT_PROFILE));
    }

    /**
     * Get the list of groups that matches the search criteria.
     *
     * @param expressionNode Expression node for the filter.
     * @param domainName     Domain name
     * @return List of user groups
     * @throws org.wso2.carbon.user.core.UserStoreException
     * @throws IdentitySCIMException
     */
    private List<String> getGroupList(ExpressionNode expressionNode, String domainName)
            throws org.wso2.carbon.user.core.UserStoreException, CharonException {

        // TODO: 2021-08-05 We need to improve this method to return Group object. Currently we cannot do this
        //  since there is no pagination support from scim endpoint and user core methods require pagination.
        String attributeName = expressionNode.getAttributeValue();
        String filterOperation = expressionNode.getOperation();
        String attributeValue = expressionNode.getValue();

        // Groups endpoint only support display uri and value uri.
        if (attributeName.equals(SCIMConstants.GroupSchemaConstants.DISPLAY_URI) || attributeName
                .equals(SCIMConstants.GroupSchemaConstants.VALUE_URI)) {

            Set<org.wso2.carbon.user.core.common.User> userList;

            // Update attribute value with the domain name.
            attributeValue = prependDomainNameToTheAttributeValue(attributeValue, domainName);

            // Listing users.
            if (attributeName.equals(SCIMConstants.GroupSchemaConstants.DISPLAY_URI)) {
                if (log.isDebugEnabled()) {
                    log.debug(String.format("Filter attribute: %s mapped to filter attribute: %s to filter users in "
                            + "groups endpoint.", attributeName, SCIMConstants.UserSchemaConstants.USER_NAME_URI));
                }
                userList = getUserNames(SCIMConstants.UserSchemaConstants.USER_NAME_URI, filterOperation,
                        attributeValue);
            } else {
                if (log.isDebugEnabled()) {
                    log.debug(String.format("Filter attribute: %s mapped to filter attribute: %s to filter users in "
                            + "groups endpoint", attributeName, SCIMConstants.CommonSchemaConstants.ID_URI));
                }
                userList = getUserNames(SCIMConstants.CommonSchemaConstants.ID_URI, filterOperation, attributeValue);
            }

            // Get the roles of the users.
            Set<String> fullRoleList = new HashSet<>();
            for (org.wso2.carbon.user.core.common.User user : userList) {
                fullRoleList.addAll(carbonUM.getRoleListOfUserWithID(user.getUserID()));
            }

            List<String> roles = new ArrayList<>(fullRoleList);
            return roles;
        } else if (attributeName.equals(SCIMConstants.GroupSchemaConstants.DISPLAY_NAME_URI)) {
            attributeValue = prependDomainNameToTheAttributeValue(attributeValue, domainName);
            List<String> roles = getRoleNames(attributeName, filterOperation, attributeValue);
            return roles;
        } else {
            List<org.wso2.carbon.user.core.common.Group> groupList =
                    carbonUM.listGroups(buildExpressionCondition(attributeName, filterOperation, attributeValue),
                            domainName, UserCoreConstants.MAX_USER_ROLE_LIST, 0, null, null);
            if (CollectionUtils.isEmpty(groupList)) {
                return new ArrayList<>();
            }
            List<String> groupNames = new ArrayList<>();
            for (org.wso2.carbon.user.core.common.Group group : groupList) {
                groupNames.add(group.getGroupName());
            }
            return groupNames;
        }
    }

    /**
     * Build ExpressionCondition for scim group filtering with group attributes.
     *
     * @param attributeName Attribute name.
     * @param filterOperation Filter operation.
     * @param attributeValue Attribute value.
     * @return ExpressionCondition for the filtering operation.
     * @throws CharonException If no mapped attribute was found.
     */
    private ExpressionCondition buildExpressionCondition(String attributeName, String filterOperation,
                                                         String attributeValue)
            throws CharonException {

        String conditionOperation;
        if (SCIMCommonConstants.EQ.equalsIgnoreCase(filterOperation)) {
            conditionOperation = ExpressionOperation.EQ.toString();
        } else if (SCIMCommonConstants.SW.equalsIgnoreCase(filterOperation)) {
            conditionOperation = ExpressionOperation.SW.toString();
        } else if (SCIMCommonConstants.EW.equalsIgnoreCase(filterOperation)) {
            conditionOperation = ExpressionOperation.EW.toString();
        } else if (SCIMCommonConstants.CO.equalsIgnoreCase(filterOperation)) {
            conditionOperation = ExpressionOperation.CO.toString();
        } else if (SCIMCommonConstants.GE.equals(filterOperation)) {
            conditionOperation = ExpressionOperation.GE.toString();
        } else if (SCIMCommonConstants.LE.equals(filterOperation)) {
            conditionOperation = ExpressionOperation.LE.toString();
        } else {
            conditionOperation = filterOperation;
        }
        String conditionAttributeName = SCIMCommonConstants.getGroupAttributeSchemaMap().get(attributeName);
        if (StringUtils.isBlank(conditionAttributeName)) {
            throw new CharonException("Unsupported Attribute: " + attributeName);
        }
        return new ExpressionCondition(conditionOperation, conditionAttributeName, attributeValue);
    }

    /**
     * Prepend the domain name in front of the attribute value to be searched.
     *
     * @param attributeValue
     * @param domainName
     * @return
     */
    private String prependDomainNameToTheAttributeValue(String attributeValue, String domainName) {

        if (StringUtils.isNotEmpty(domainName)) {
            return domainName + CarbonConstants.DOMAIN_SEPARATOR + attributeValue;
        } else {
            return attributeValue;
        }
    }

    /**
     * Return group names when search using meta data; list of groups.
     *
     * @param attributeName   Attribute name which is used to search.
     * @param filterOperation Operator value.
     * @param attributeValue  Search value.
     * @param domainName      Domain to be filtered.
     * @return list of groups
     * @throws org.wso2.carbon.user.core.UserStoreException
     * @throws IdentitySCIMException
     */
    private List<String> getGroupNamesFromDB(String attributeName, String filterOperation, String attributeValue,
                                             String domainName) throws org.wso2.carbon.user.core.UserStoreException,
            IdentitySCIMException {

        String searchAttribute = getSearchAttribute(attributeName, filterOperation, attributeValue,
                SQL_FILTERING_DELIMITER);
        SCIMGroupHandler groupHandler = new SCIMGroupHandler(carbonUM.getTenantId());
        if (log.isDebugEnabled()) {
            log.debug(String.format("Filtering roleNames from DB from search attribute: %s", searchAttribute));
        }
        return Arrays.asList(groupHandler.getGroupListFromAttributeName(attributeName, searchAttribute, domainName));
    }

    private boolean isPaginatedUserStoreAvailable() {

        String enablePaginatedUserStore = IdentityUtil.getProperty(ENABLE_PAGINATED_USER_STORE);
        if (StringUtils.isNotBlank(enablePaginatedUserStore)) {
            return Boolean.parseBoolean(enablePaginatedUserStore);
        }
        return true;
    }

    private boolean isRemoveDuplicateUsersInUsersResponseEnabled() {

        String removeDuplicateUsersInUsersResponse =
                IdentityUtil.getProperty(SCIMCommonConstants.SCIM_2_REMOVE_DUPLICATE_USERS_IN_USERS_RESPONSE);
        if (StringUtils.isNotBlank(removeDuplicateUsersInUsersResponse)) {
            return Boolean.parseBoolean(removeDuplicateUsersInUsersResponse);
        }
        return false;
    }

    /**
     * Check whether claim is an immutable claim.
     *
     * @param claim claim URI.
     * @return
     */
    private boolean isImmutableClaim(String claim) throws UserStoreException {

        Map<String, String> claimMappings = SCIMCommonUtils.getSCIMtoLocalMappings();

        return claim.equals(claimMappings.get(SCIMConstants.CommonSchemaConstants.ID_URI)) ||
                claim.equals(claimMappings.get(SCIMConstants.CommonSchemaConstants.CREATED_URI)) ||
                claim.equals(claimMappings.get(SCIMConstants.UserSchemaConstants.FAMILY_NAME_URI)) ||
                claim.contains(UserCoreConstants.ClaimTypeURIs.IDENTITY_CLAIM_URI_PREFIX);
    }

    /**
     * Get the local claims mapped to the required scim claims.
     */
    private List<String> getRequiredClaimsInLocalDialect(Map<String, String> scimToLocalClaimsMap, Map<String,
            Boolean> requiredAttributes)
            throws UserStoreException {

        List<String> requiredClaims = getOnlyRequiredClaims(scimToLocalClaimsMap.keySet(), requiredAttributes);
        List<String> requiredClaimsInLocalDialect;
        if (MapUtils.isNotEmpty(scimToLocalClaimsMap)) {
            scimToLocalClaimsMap.keySet().retainAll(requiredClaims);
            requiredClaimsInLocalDialect = new ArrayList<>(scimToLocalClaimsMap.values());
        } else {
            if (log.isDebugEnabled()) {
                log.debug("SCIM to Local Claim mappings list is empty.");
            }
            requiredClaimsInLocalDialect = new ArrayList<>();
        }
        return requiredClaimsInLocalDialect;
    }

    /**
     * Evaluate old user claims and the new claims. Then DELETE, ADD and MODIFY user claim values. The DELETE,
     * ADD and MODIFY operations are done in the same order.
     *
     * @param user         {@link User} object.
     * @param oldClaimList User claim list for the user's existing state.
     * @param newClaimList User claim list for the user's new state.
     * @throws UserStoreException Error while accessing the user store.
     * @throws CharonException    {@link CharonException}.
     * @throws BadRequestException If a claim restricted for the initiating persona is targeted.
     */
    private void updateUserClaims(User user, Map<String, String> oldClaimList,
                                  Map<String, String> newClaimList)
            throws UserStoreException, CharonException, BadRequestException {

        Map<String, String> userClaimsToBeAdded = new HashMap<>(newClaimList);
        Map<String, String> userClaimsToBeDeleted = new HashMap<>(oldClaimList);
        Map<String, String> userClaimsToBeModified = new HashMap<>();

        // Get all the old claims, which are not available in the new claims.
        userClaimsToBeDeleted.keySet().removeAll(newClaimList.keySet());

        // Get all the new claims, which are not available in the existing claims.
        userClaimsToBeAdded.keySet().removeAll(oldClaimList.keySet());

        // Get all new claims, which are only modifying the value of an existing claim.
        for (Map.Entry<String, String> eachNewClaim : newClaimList.entrySet()) {
            if (oldClaimList.containsKey(eachNewClaim.getKey()) &&
                    !oldClaimList.get(eachNewClaim.getKey()).equals(eachNewClaim.getValue())) {
                userClaimsToBeModified.put(eachNewClaim.getKey(), eachNewClaim.getValue());
            }
        }

        // Combine the claims to be added and modified.
        userClaimsToBeModified.putAll(userClaimsToBeAdded);

        // Remove the restricted claims from PUT requests. Otherwise, validate that none of them are being updated.
        Flow currentFlow = IdentityContext.getThreadLocalIdentityContext().getCurrentFlow();
        if (currentFlow != null) {
            Set<String> claimsBeingUpdated = new HashSet<>(userClaimsToBeModified.keySet());
            claimsBeingUpdated.addAll(userClaimsToBeDeleted.keySet());
            if (!Boolean.TRUE.equals(SCIMCommonUtils.getThreadLocalIsMeEndpointPatchRequest()) &&
                    isReadOnlyAttributesEnforced()) {
                removeRestrictedClaimsFromUpdate(user, currentFlow.getInitiatingPersona(), claimsBeingUpdated,
                        userClaimsToBeAdded, userClaimsToBeModified, userClaimsToBeDeleted);
            } else {
                validateClaimsBeingUpdated(currentFlow.getInitiatingPersona(), claimsBeingUpdated);
            }
        } else if (log.isDebugEnabled()) {
            log.debug("No flow found in the identity context. Skipping the claim update restrictions for user: " +
                    user.getId());
        }

        boolean isExecutableUserProfileUpdate =
                SCIMCommonUtils.isExecutableUserProfileUpdate(userClaimsToBeModified, userClaimsToBeDeleted);
        if (isExecutableUserProfileUpdate) {
            preUpdateProfileActionExecutor.execute(user, userClaimsToBeModified, userClaimsToBeDeleted);
        }

        if (log.isDebugEnabled()) {
            log.debug(String.format(
                    "Updating user claims for user '%s'. Claims to be added: %s, to be deleted: %s, to be modified: %s",
                    user.getId(), userClaimsToBeAdded.keySet(), userClaimsToBeDeleted.keySet(),
                    userClaimsToBeModified.keySet()));
        }

        Map<String, String> claimsDeleted = new HashMap<>();
        // Remove user claims.
        for (Map.Entry<String, String> entry : userClaimsToBeDeleted.entrySet()) {
            if (!isImmutableClaim(entry.getKey())) {
                carbonUM.deleteUserClaimValueWithID(user.getId(), entry.getKey(), null);
                claimsDeleted.put(entry.getKey(), entry.getValue());
            }
        }

        /*
        Preserve only the original claims added or updated by the user,
        preventing any additional claims injected by the user store via update.
         */
        Map<String, String> claimsAddedOrUpdatedByUser = new HashMap<>(userClaimsToBeModified);
        // Update user claims.
        boolean hasEnteredAccountManagementFlow = false;
        try {
            hasEnteredAccountManagementFlow = enterAccountManagementSubFlow(userClaimsToBeModified);
            carbonUM.setUserClaimValuesWithID(user.getId(), userClaimsToBeModified, null);
        } finally {
            if (hasEnteredAccountManagementFlow) {
                IdentityContext.getThreadLocalIdentityContext().exitFlow();
            }
        }

        boolean isNonAccountStateOrNonVerificationClaimChanged =
                containsNonAccountStateOrNonVerificationClaim(claimsAddedOrUpdatedByUser.keySet()) ||
                containsNonAccountStateOrNonVerificationClaim(claimsDeleted.keySet());
        if (isExecutableUserProfileUpdate && isNonAccountStateOrNonVerificationClaimChanged) {
            publishUserProfileUpdateEvent(user, userClaimsToBeAdded, claimsAddedOrUpdatedByUser, claimsDeleted,
                    oldClaimList);
        }
    }

    /**
     * Evaluate old user claims and the new claims. Then DELETE, ADD and MODIFY user claim values. The DELETE,
     * ADD and MODIFY operations are done in the same order. Multivalued claims are treated separately.
     *
     * @param user                           {@link User} object.
     * @param oldClaimList                   User claim list for the user's existing state.
     * @param newClaimList                   User claim list for the user's new state.
     * @param allSimpleMultiValuedClaimsList User claim list which maps to simple multi-valued attributes in SCIM
     *                                       schema.
     * @throws UserStoreException  Error while accessing the user store.
     * @throws CharonException     {@link CharonException}.
     * @throws BadRequestException If a claim restricted for the initiating persona is targeted.
     */
    private void updateUserClaims(User user, Map<String, String> oldClaimList,
                                  Map<String, String> newClaimList, Map<String, String> allSimpleMultiValuedClaimsList)
            throws UserStoreException, CharonException, BadRequestException {

        Map<String, List<String>> simpleMultiValuedClaimsToBeAdded = new HashMap<>();
        Map<String, List<String>> simpleMultiValuedClaimsToBeRemoved = new HashMap<>();

        // Prepare values to be added and removed related to simple multi-valued attributes.
        for (String key : allSimpleMultiValuedClaimsList.keySet()) {
            String separator = ",";
            if (StringUtils.isNotEmpty(FrameworkUtils.getMultiAttributeSeparator())) {
                separator = FrameworkUtils.getMultiAttributeSeparator();
            }
            if (oldClaimList.containsKey(key) && newClaimList.containsKey(key)) {
                List<String> oldValue = Arrays.asList(oldClaimList.get(key).split(separator));
                List<String> newValue = Arrays.asList(newClaimList.get(key).split(separator));
                if (!(CollectionUtils.subtract(oldValue, newValue)).isEmpty()) {
                    simpleMultiValuedClaimsToBeRemoved.put(key,
                            (List<String>) CollectionUtils.subtract(oldValue, newValue));
                }
                if (!(CollectionUtils.subtract(newValue, oldValue)).isEmpty()) {
                    simpleMultiValuedClaimsToBeAdded.put(key,
                            (List<String>) CollectionUtils.subtract(newValue, oldValue));
                }
            } else if (oldClaimList.containsKey(key) && !newClaimList.containsKey(key)) {
                simpleMultiValuedClaimsToBeRemoved.put(key, Arrays.asList(oldClaimList.get(key).split(separator)));
            } else if (!oldClaimList.containsKey(key) && newClaimList.containsKey(key)) {
                simpleMultiValuedClaimsToBeAdded.put(key, Arrays.asList(newClaimList.get(key).split(separator)));
            }
        }
        /*
        If the newClaimList has a claim with empty value and the claim is not exist in the oldClaimList, remove that
        claim from newClaimList.
         */
        newClaimList.entrySet()
                .removeIf(entry -> entry.getValue().isEmpty() && !oldClaimList.containsKey(entry.getKey()));

        /*
        Prepare user claims expect multi-valued claims to be added, deleted and modified.
        Remove simple multi-valued claims URIS from existing claims and updated user's claims.
        oldClaimList and newClaimList are not modifying to reuse for NotImplemented exception.
         */
        Map<String, String> oldClaimListExcludingMultiValuedClaims = new HashMap<>(oldClaimList);
        oldClaimListExcludingMultiValuedClaims.keySet().removeAll(allSimpleMultiValuedClaimsList.keySet());

        Map<String, String> newClaimListExcludingMultiValuedClaims = new HashMap<>(newClaimList);
        newClaimListExcludingMultiValuedClaims.keySet().removeAll(allSimpleMultiValuedClaimsList.keySet());

        Map<String, String> userClaimsToBeAdded = new HashMap<>(newClaimListExcludingMultiValuedClaims);
        Map<String, String> userClaimsToBeDeleted = new HashMap<>(oldClaimListExcludingMultiValuedClaims);
        Map<String, String> userClaimsToBeModified = new HashMap<>();

        // Get all the old claims, which are not available in the new claims.
        userClaimsToBeDeleted.keySet().removeAll(newClaimListExcludingMultiValuedClaims.keySet());

        // Get all the new claims, which are not available in the existing claims.
        userClaimsToBeAdded.keySet().removeAll(oldClaimListExcludingMultiValuedClaims.keySet());

        // Get all new claims, which are only modifying the value of an existing claim.
        for (Map.Entry<String, String> eachNewClaim : newClaimListExcludingMultiValuedClaims.entrySet()) {
            if (oldClaimListExcludingMultiValuedClaims.containsKey(eachNewClaim.getKey()) &&
                    !oldClaimListExcludingMultiValuedClaims.get(eachNewClaim.getKey()).trim()
                            .equals(eachNewClaim.getValue())) {
                userClaimsToBeModified.put(eachNewClaim.getKey(), eachNewClaim.getValue());
            }
        }

        // Combine the claims to be added and modified.
        userClaimsToBeModified.putAll(userClaimsToBeAdded);

        // Validate that none of the claims being added or modified are restricted for the initiating persona.
        Flow currentFlow = IdentityContext.getThreadLocalIdentityContext().getCurrentFlow();
        if (currentFlow != null) {
            Set<String> claimsBeingUpdated = new HashSet<>(userClaimsToBeModified.keySet());
            claimsBeingUpdated.addAll(userClaimsToBeDeleted.keySet());
            claimsBeingUpdated.addAll(simpleMultiValuedClaimsToBeAdded.keySet());
            claimsBeingUpdated.addAll(simpleMultiValuedClaimsToBeRemoved.keySet());
            validateClaimsBeingUpdated(currentFlow.getInitiatingPersona(), claimsBeingUpdated);
        } else if (log.isDebugEnabled()) {
            log.debug("No flow found in the identity context. Skipping the claim update restrictions for user: " +
                    user.getId());
        }

        boolean isExecutableUserProfileUpdate =
                SCIMCommonUtils.isExecutableUserProfileUpdate(userClaimsToBeModified, userClaimsToBeDeleted,
                        simpleMultiValuedClaimsToBeAdded, simpleMultiValuedClaimsToBeRemoved);
        Map<String, String> userClaimsToBeModifiedIncludingMultiValueClaims = new HashMap<>(userClaimsToBeModified);

        if (isExecutableUserProfileUpdate) {

            Map<String, String> multiValuedClaimsToModify =
                    SCIMCommonUtils.getSimpleMultiValuedClaimsToModify(oldClaimList, simpleMultiValuedClaimsToBeAdded,
                            simpleMultiValuedClaimsToBeRemoved);
            userClaimsToBeModifiedIncludingMultiValueClaims.putAll(multiValuedClaimsToModify);

            preUpdateProfileActionExecutor.execute(user, userClaimsToBeModifiedIncludingMultiValueClaims,
                    userClaimsToBeDeleted);
        }

        if (log.isDebugEnabled()) {
            log.debug(String.format(
                    "Updating user claims for user '%s'. Claims to be added: %s, to be deleted: %s, to be modified: %s",
                    user.getId(), userClaimsToBeAdded.keySet(), userClaimsToBeDeleted.keySet(),
                    userClaimsToBeModified.keySet()));
        }

        // Remove user claims.
        Map<String,String> claimsDeleted = new HashMap<>();
        for (Map.Entry<String, String> entry : userClaimsToBeDeleted.entrySet()) {
            if (!isImmutableClaim(entry.getKey())) {
                carbonUM.deleteUserClaimValueWithID(user.getId(), entry.getKey(), null);
                claimsDeleted.put(entry.getKey(), entry.getValue());
            }
        }

        // Update user claims.
        boolean hasEnteredAccountManagementFlow = false;
        try {
            hasEnteredAccountManagementFlow = enterAccountManagementSubFlow(userClaimsToBeModified);
            if (MapUtils.isEmpty(simpleMultiValuedClaimsToBeAdded) &&
                    MapUtils.isEmpty(simpleMultiValuedClaimsToBeRemoved)) {
                // If no multi-valued attribute is modified.
                carbonUM.setUserClaimValuesWithID(user.getId(), userClaimsToBeModified, null);
            } else {
                carbonUM.setUserClaimValuesWithID(user.getId(), convertClaimValuesToList(oldClaimList),
                        simpleMultiValuedClaimsToBeAdded, simpleMultiValuedClaimsToBeRemoved,
                        convertClaimValuesToList(userClaimsToBeModified), null);
            }
        } finally {
            if (hasEnteredAccountManagementFlow) {
                IdentityContext.getThreadLocalIdentityContext().exitFlow();
            }
        }

        // userClaimsToBeModified already includes the userClaimsToBeAdded as well.
        boolean isNonAccountStateOrNonVerificationClaimChanged =
                containsNonAccountStateOrNonVerificationClaim(userClaimsToBeModifiedIncludingMultiValueClaims.keySet())
                        || containsNonAccountStateOrNonVerificationClaim(claimsDeleted.keySet());
        if (isExecutableUserProfileUpdate && isNonAccountStateOrNonVerificationClaimChanged) {
            publishUserProfileUpdateEvent(user, userClaimsToBeAdded, userClaimsToBeModifiedIncludingMultiValueClaims,
                    claimsDeleted, oldClaimList);
        }
    }

    /**
     * Convert the claim values to list of strings.
     *
     * @param claimMap Map of claim URIs against claim value as string.
     * @return Map of claim URIs against claim value as a list of string.
     */
    private Map<String, List<String>> convertClaimValuesToList(Map<String, String> claimMap) {

        Map<String, List<String>> claimMapWithListValues = new HashMap<>();
        String claimValueSeparator = FrameworkUtils.getMultiAttributeSeparator();
        if (StringUtils.isEmpty(claimValueSeparator)) {
            claimValueSeparator = ",";
        }
        for (Map.Entry<String, String> entry : claimMap.entrySet()) {
            String[] claimValue = entry.getValue().split(claimValueSeparator);
            claimMapWithListValues.put(entry.getKey(), Arrays.asList(claimValue));
        }
        return claimMapWithListValues;
    }

    /**
     * Validate whether the user exists in a userstore.
     *
     * @param user User object.
     * @return Whether the user exists in the userstore.
     * @throws org.wso2.carbon.user.core.UserStoreException Error occurred while checking user existence by id.
     * @throws CharonException                              Error occurred while checking user existence by username.
     */
    private boolean validateUserExistence(User user)
            throws org.wso2.carbon.user.core.UserStoreException, CharonException {

        if (StringUtils.isNotEmpty(user.getId())) {
            return carbonUM.isExistingUserWithID(user.getId());
        } else {
            return carbonUM.isExistingUser(user.getUserName());
        }
    }

    /**
     * Method to filter hybrid roles (Application & Internal) from a search value.
     *
     * @param domainInAttributeValue domain of the hybrid role
     * @param searchAttribute        search value
     * @return Array of filtered hybrid roles.
     * @throws org.wso2.carbon.user.core.UserStoreException
     */
    private List<String> filterHybridRoles(String domainInAttributeValue, String searchAttribute)
            throws org.wso2.carbon.user.core.UserStoreException {

        List<String> roleList = new ArrayList<>();
        // Get filtered hybrid roles by passing noInternalRoles=false.
        String[] hybridRoles = ((AbstractUserStoreManager) carbonUM)
                .getRoleNames(searchAttribute, MAX_ITEM_LIMIT_UNLIMITED, false, true, true);
        // Iterate through received hybrid roles and filter out specific hybrid role
        // domain(Application or Internal) values.
        for (String hybridRole : hybridRoles) {
            if (domainInAttributeValue != null && !hybridRole.toLowerCase().startsWith(domainInAttributeValue.toLowerCase())) {
                continue;
            }
            if (hybridRole.toLowerCase().startsWith(SCIMCommonConstants.INTERNAL_DOMAIN.toLowerCase()) || hybridRole
                    .toLowerCase().startsWith(SCIMCommonConstants.APPLICATION_DOMAIN.toLowerCase())) {
                roleList.add(hybridRole);
            }
        }
        return roleList;
    }

    /**
     * Get the list of hybrid roles that were created while SCIM is disabled in the user store.
     *
     * @param roles     Roles list.
     * @param scimRoles Roles created while SCIM is enabled in the user store.
     * @return List of hybrid roles created while SCIM is disabled in the user store.
     */
    private List<String> getSCIMDisabledHybridRoleList(Set<String> roles, Set<String> scimRoles) {

        List<String> scimDisabledHybridRoles = new ArrayList<>();
        for (String role : roles) {
            if (!scimRoles.contains(role) && SCIMCommonUtils.isHybridRole(role) && !UserCoreUtil.isEveryoneRole(role,
                    carbonUM.getRealmConfiguration())) {
                scimDisabledHybridRoles.add(role);
            }
        }

        return scimDisabledHybridRoles;
    }

    /**
     * Create and add group attributes to the IDN_SCIM_GROUP table for hybrid roles created while SCIM is disabled in
     * the user store.
     *
     * @param scimDisabledHybridRoles List of hybrid roles created while SCIM is disabled in the user store.
     * @throws org.wso2.carbon.user.core.UserStoreException Error in loading user store manager.
     * @throws IdentitySCIMException                        Error in persisting.
     */
    private void createSCIMAttributesForSCIMDisabledHybridRoles(List<String> scimDisabledHybridRoles)
            throws org.wso2.carbon.user.core.UserStoreException, IdentitySCIMException {

        Map<String, Map<String, String>> attributesList = new HashMap<>();

        for (String scimDisabledHybridRole : scimDisabledHybridRoles) {
            Map<String, String> groupAttributes = new HashMap<>();
            String id = UUID.randomUUID().toString();
            groupAttributes.put(SCIMConstants.CommonSchemaConstants.ID_URI, id);
            String createdDate = AttributeUtil.formatDateTime(Instant.now().truncatedTo(ChronoUnit.MICROS));
            groupAttributes.put(SCIMConstants.CommonSchemaConstants.CREATED_URI, createdDate);
            groupAttributes.put(SCIMConstants.CommonSchemaConstants.LAST_MODIFIED_URI, createdDate);
            groupAttributes.put(SCIMConstants.CommonSchemaConstants.LOCATION_URI, SCIMCommonUtils.getSCIMGroupURL(id));
            attributesList.put(scimDisabledHybridRole, groupAttributes);
        }

        GroupDAO groupDAO = new GroupDAO();
        groupDAO.addSCIMGroupAttributesToSCIMDisabledHybridRoles(carbonUM.getTenantId(), attributesList);
        if (log.isDebugEnabled()) {
            log.debug("Persisted SCIM metadata for hybrid roles created while SCIM is disabled in the user store.");
        }
    }

    /**
     * Get permissions of a group.
     *
     * @param groupName group name.
     * @return String[] of permissions.
     * @throws UserStoreException
     * @throws RolePermissionException
     */
    public String[] getGroupPermissions(String groupName) throws UserStoreException, RolePermissionException {

        return SCIMCommonComponentHolder.getRolePermissionManagementService().getRolePermissions(groupName,
                carbonUM.getTenantId());
    }

    /**
     * Set permissions of a group.
     *
     * @param groupName   group name.
     * @param permissions array of permissions.
     * @throws UserStoreException
     * @throws RolePermissionException
     */
    public void setGroupPermissions(String groupName, String[] permissions) throws RolePermissionException {

        SCIMCommonComponentHolder.getRolePermissionManagementService().setRolePermissions(groupName, permissions);
    }

    /**
     * Add or remove permissions of a group.
     *
     * @param groupName          group name.
     * @param permissionToAdd    permissions to add.
     * @param permissionToRemove permissions to remove.
     * @throws UserStoreException
     * @throws RolePermissionException
     */
    public void updatePermissionListOfGroup(String groupName, String[] permissionToAdd, String[] permissionToRemove)
            throws UserStoreException, RolePermissionException {

        List permissions = Arrays.asList(getGroupPermissions(groupName));
        if (permissions.isEmpty()) {
            if (ArrayUtils.isNotEmpty(permissionToAdd)) {
                SCIMCommonComponentHolder.getRolePermissionManagementService().setRolePermissions(groupName,
                        permissionToAdd);
            }
        } else {
            if (ArrayUtils.isNotEmpty(permissionToAdd)) {
                permissions = ListUtils.union(permissions, Arrays.asList(permissionToAdd));
            }
            if (ArrayUtils.isNotEmpty(permissionToRemove)) {
                permissions = ListUtils.subtract(permissions, Arrays.asList(permissionToRemove));
            }
            SCIMCommonComponentHolder.getRolePermissionManagementService().setRolePermissions(groupName,
                    (String[]) permissions.toArray(new String[0]));
        }
    }

    @Override
    public List<Attribute> getCoreSchema() throws CharonException {

        Map<ExternalClaim, LocalClaim> scimClaimToLocalClaimMap =
                getMappedLocalClaimsForDialect(SCIMCommonConstants.SCIM_CORE_CLAIM_DIALECT, tenantDomain);
        Map<String, Attribute> filteredFlatAttributeMap = getFilteredSchemaAttributes(scimClaimToLocalClaimMap);
        Map<String, Attribute> hierarchicalAttributeMap = buildHierarchicalAttributeMapForStandardSchema
                (filteredFlatAttributeMap);

        List<Attribute> coreSchemaAttributesList = new ArrayList(hierarchicalAttributeMap.values());
        if (log.isDebugEnabled()) {
            logSchemaAttributes(coreSchemaAttributesList);
        }

        return coreSchemaAttributesList;
    }

    @Override
    public List<Attribute> getUserSchema() throws CharonException {

        Map<ExternalClaim, LocalClaim> scimClaimToLocalClaimMap =
                getMappedLocalClaimsForDialect(SCIMCommonConstants.SCIM_USER_CLAIM_DIALECT, tenantDomain);

        Map<String, Attribute> filteredFlatAttributeMap = getFilteredUserSchemaAttributes(scimClaimToLocalClaimMap);
        Map<String, Attribute> hierarchicalAttributeMap = buildHierarchicalAttributeMapForStandardSchema
                (filteredFlatAttributeMap);

        List<Attribute> userSchemaAttributesList = new ArrayList(hierarchicalAttributeMap.values());
        if (log.isDebugEnabled()) {
            logSchemaAttributes(userSchemaAttributesList);
        }

        return userSchemaAttributesList;
    }

    /**
     * Returns the schema of the enterprise user extension in SCIM 2.0.
     *
     * @return List of attributes of enterprise user extension
     * @throws CharonException
     */
    @Override
    public List<Attribute> getEnterpriseUserSchema() throws CharonException {

        List<Attribute> enterpriseUserSchemaAttributesList = null;

        if (SCIMCommonUtils.isUserExtensionEnabled()) {
            Map<ExternalClaim, LocalClaim> scimClaimToLocalClaimMap =
                    getMappedLocalClaimsForDialect(SCIM_ENTERPRISE_USER_CLAIM_DIALECT,
                            tenantDomain);

            Map<String, Attribute> filteredAttributeMap =
                    getFilteredSchemaAttributes(scimClaimToLocalClaimMap);
            Map<String, Attribute> hierarchicalAttributeMap =
                    buildHierarchicalAttributeMapForExtendedSchema(filteredAttributeMap, true, false);

            enterpriseUserSchemaAttributesList = new ArrayList(hierarchicalAttributeMap.values());

            if (log.isDebugEnabled()) {
                logSchemaAttributes(enterpriseUserSchemaAttributesList);
            }
        } else {
            if (log.isDebugEnabled()) {
                log.debug("Enterprise user schema support disabled.");
            }
        }
        return enterpriseUserSchemaAttributesList;
    }

    /**
     * Returns the schema of the system user extension in SCIM 2.0.
     *
     * @return List of attributes of system user extension
     * @throws CharonException Error while retrieving schema attribute details.
     */
    @Override
    public List<Attribute> getSystemUserSchema() throws CharonException {

        List<Attribute> systemUserSchemaAttributesList = null;

        if (SCIMCommonUtils.isUserExtensionEnabled()) {
            Map<ExternalClaim, LocalClaim> scimClaimToLocalClaimMap =
                    getMappedLocalClaimsForDialect(SCIM_SYSTEM_USER_CLAIM_DIALECT, tenantDomain);

            Map<String, Attribute> filteredAttributeMap =
                    getFilteredSchemaAttributes(scimClaimToLocalClaimMap);
            Map<String, Attribute> hierarchicalAttributeMap =
                    buildHierarchicalAttributeMapForExtendedSchema(filteredAttributeMap, false, true);

            systemUserSchemaAttributesList = new ArrayList(hierarchicalAttributeMap.values());

            if (log.isDebugEnabled()) {
                logSchemaAttributes(systemUserSchemaAttributesList);
            }
        } else {
            log.debug("System user schema support disabled.");
        }
        return systemUserSchemaAttributesList;
    }

    /**
     * Returns the schema of the agent user extension in SCIM 2.0.
     *
     * @return List of attributes of agent user extension
     * @throws CharonException
     */
    @Override
    public List<Attribute> getAgentUserSchema() throws CharonException {

        List<Attribute> agentUserSchemaAttributesList = null;

        if (IdentityUtil.isAgentIdentityEnabled() && SCIMCommonUtils.isUserExtensionEnabled()) {
            Map<ExternalClaim, LocalClaim> scimClaimToLocalClaimMap =
                    getMappedLocalClaimsForDialect(SCIMCommonConstants.SCIM_AGENT_CLAIM_DIALECT, tenantDomain);

            Map<String, Attribute> filteredAttributeMap =
                    getFilteredSchemaAttributes(scimClaimToLocalClaimMap);
            Map<String, Attribute> hierarchicalAttributeMap =
                    buildHierarchicalAttributeMapForExtendedSchema(filteredAttributeMap, false, false);

            agentUserSchemaAttributesList = new ArrayList(hierarchicalAttributeMap.values());

            if (log.isDebugEnabled()) {
                logSchemaAttributes(agentUserSchemaAttributesList);
            }
        } else {
            log.debug("Agent user schema support disabled.");
        }
        return agentUserSchemaAttributesList;
    }

    /**
     * Get mapped local claims for the claims in specified external claim dialect.
     *
     * @param externalClaimDialect
     * @param tenantDomain
     * @return
     * @throws ClaimMetadataException
     */
    private Map<ExternalClaim, LocalClaim> getMappedLocalClaimsForDialect(String externalClaimDialect,
                                                                          String tenantDomain) throws CharonException {

        try {
            List<ExternalClaim> externalClaimList =
                    this.claimMetadataManagementService.getExternalClaims(externalClaimDialect, tenantDomain);
            List<LocalClaim> localClaimList = this.claimMetadataManagementService.getLocalClaims(tenantDomain);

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
     * Get mapped local claim for specified external claim.
     *
     * @param externalClaim
     * @param localClaimList
     * @return
     */
    private Optional<LocalClaim> getMappedLocalClaim(ExternalClaim externalClaim, List<LocalClaim> localClaimList) {

        if (localClaimList == null) {
            return Optional.empty();
        }

        return localClaimList.stream()
                .filter(localClaim -> localClaim.getClaimURI().equals(externalClaim.getMappedLocalClaim()))
                .findAny();
    }

    /**
     * Get filtered claims that can be used in the schema attributes.
     * This will allow only the username claim or the claims with supported-by-default value true.
     *
     * @param scimClaimToLocalClaimMap
     * @return
     */
    private Map<String, Attribute> getFilteredUserSchemaAttributes(Map<ExternalClaim, LocalClaim>
                                                                           scimClaimToLocalClaimMap) {

        Map<String, Attribute> filteredFlatAttributeMap = new HashMap<>();

        for (Map.Entry<ExternalClaim, LocalClaim> entry : scimClaimToLocalClaimMap.entrySet()) {

            ExternalClaim scimClaim = entry.getKey();
            LocalClaim mappedLocalClaim = entry.getValue();

            if (isSupportedByDefault(mappedLocalClaim) || isUsernameClaim(scimClaim)) {
                // Return only the schema of supported-by-default claims and the username claim.
                Attribute schemaAttribute = getSchemaAttributes(scimClaim, mappedLocalClaim);
                filteredFlatAttributeMap.put(schemaAttribute.getName(), schemaAttribute);
            }
        }

        return filteredFlatAttributeMap;
    }

    /**
     * Get filtered claims based on property `isSupportedByDefault` of mapped local dialect claim.
     *
     * @param scimClaimToLocalClaimMap
     * @return List of filtered attributes.
     */
    private Map<String, Attribute> getFilteredSchemaAttributes(Map<ExternalClaim, LocalClaim>
                                                                                     scimClaimToLocalClaimMap) {

        return scimClaimToLocalClaimMap.entrySet().stream()
                .filter(entry -> isSupportedByDefault(entry.getValue()))
                .map(e -> getSchemaAttributes(e.getKey(), e.getValue()))
                .collect(Collectors.toMap(Attribute::getName, Function.identity()));
    }

    private boolean isSupportedByDefault(LocalClaim mappedLocalClaim) {

        String globalSupportedByDefault =
                mappedLocalClaim.getClaimProperty(ClaimConstants.SUPPORTED_BY_DEFAULT_PROPERTY);

        boolean profileSpecificSupportedByDefault = mappedLocalClaim.getClaimProperties().entrySet().stream()
                .filter(entry -> StringUtils.startsWith(entry.getKey(), ClaimConstants.PROFILES_CLAIM_PROPERTY_PREFIX))
                .anyMatch(entry -> {
                    String[] profilePropertyKeyArray = entry.getKey().split("\\.");
                    return profilePropertyKeyArray.length == 3 &&
                            StringUtils.endsWith(entry.getKey(), ClaimConstants.SUPPORTED_BY_DEFAULT_PROPERTY) &&
                            Boolean.parseBoolean(entry.getValue());
                });

        return Boolean.parseBoolean(globalSupportedByDefault) || profileSpecificSupportedByDefault;
    }

    private boolean isUsernameClaim(ExternalClaim scimClaim) {

        return SCIMConstants.UserSchemaConstants.USER_NAME_URI.equals(scimClaim.getClaimURI());
    }

    /**
     * Build and return the Charon Attribute representation using the claim metadata.
     *
     * @param scimClaim
     * @param mappedLocalClaim
     * @return
     */
    private Attribute getSchemaAttributes(ExternalClaim scimClaim, LocalClaim mappedLocalClaim) {

        String name = scimClaim.getClaimURI();
        String claimDialectURI = scimClaim.getClaimDialectURI();
        boolean isExtensionAttr = false;
        boolean isSystemSchemaAttr = false;
        boolean isCustomSchemaAttr = false;
        boolean isComplexCustomAttr = false;

        if (SCIMUserSchemaExtensionBuilder.getInstance().getExtensionSchema() != null
                && SCIMUserSchemaExtensionBuilder.getInstance().getExtensionSchema().getURI().equals(claimDialectURI)) {
            isExtensionAttr = true;
        }
        if (SCIMSystemSchemaExtensionBuilder.getInstance().getExtensionSchema() != null
                && SCIMSystemSchemaExtensionBuilder.getInstance().getExtensionSchema().getURI()
                .equals(claimDialectURI)) {
            isSystemSchemaAttr = true;
        }
        if (getCustomSchemaURI() != null) {
            isCustomSchemaAttr = getCustomSchemaURI().equalsIgnoreCase(claimDialectURI);
        }
        if (mappedLocalClaim != null && mappedLocalClaim.getClaimProperties() != null) {
            for (Map.Entry<String, String> claimProperty : mappedLocalClaim.getClaimProperties().entrySet()) {
                if (SCIMConfigConstants.DATA_TYPE.equalsIgnoreCase(claimProperty.getKey())) {
                    isComplexCustomAttr = SCIMDefinitions.DataType.COMPLEX.name().equalsIgnoreCase(
                            claimProperty.getValue());
                    break;
                }
            }
        }

        if (name.startsWith(scimClaim.getClaimDialectURI())) {
            name = name.substring(scimClaim.getClaimDialectURI().length() + 1);
        }

        AbstractAttribute attribute;
        if (isComplexCustomAttr || (isComplexAttribute(name) && !isCustomSchemaAttr && !isSystemSchemaAttr)) {
            attribute = new ComplexAttribute(name);
        } else {
            attribute = new SimpleAttribute(name, null);
        }

        populateBasicAttributes(mappedLocalClaim, attribute, isExtensionAttr, isSystemSchemaAttr, isCustomSchemaAttr);

        return attribute;
    }

    private boolean isComplexAttribute(String name) {

        switch (name) {
            case "manager":
            case "name":
            case "emails":
            case "phoneNumbers":
            case "ims":
            case "photos":
            case "addresses":
            case "groups":
            case "entitlements":
            case "roles":
            case "x509Certificates":
                return true;
            default:
                return false;
        }
    }

    private boolean isBooleanAttribute(String name) {

        return "active".equals(name);
    }

    private boolean isMultivaluedAttribute(String name) {

        switch (name) {
            case "emails":
            case "phoneNumbers":
            case "ims":
            case "photos":
            case "addresses":
            case "groups":
            case "entitlements":
            case "roles":
            case "x509Certificates":
                return true;
            default:
                return false;
        }
    }

    private SCIMDefinitions.DataType getCustomAttrDataType(String dataType) {

        dataType = dataType.toUpperCase();

        switch (SCIMDefinitions.DataType.valueOf(dataType)) {
            case BOOLEAN:
                return SCIMDefinitions.DataType.BOOLEAN;
            case DECIMAL:
                return SCIMDefinitions.DataType.DECIMAL;
            case INTEGER:
                return SCIMDefinitions.DataType.INTEGER;
            case DATE_TIME:
                return SCIMDefinitions.DataType.DATE_TIME;
            case DATE:
                return SCIMDefinitions.DataType.DATE;
            case EPOCH:
                return SCIMDefinitions.DataType.EPOCH;
            case BINARY:
                return SCIMDefinitions.DataType.BINARY;
            case REFERENCE:
                return SCIMDefinitions.DataType.REFERENCE;
            case COMPLEX:
                return SCIMDefinitions.DataType.COMPLEX;
            default:
                return SCIMDefinitions.DataType.STRING;
        }
    }

    /**
     * Populates basic Charon Attributes details using the claim metadata.
     *
     * @param mappedLocalClaim Mapped local claim.
     * @param attribute        Charon Attribute.
     */
    private void populateBasicAttributes(LocalClaim mappedLocalClaim, AbstractAttribute attribute, boolean
            isEnterpriseExtensionAttr, boolean isSystemSchemaAttr, boolean isCustomSchemaAttr) {

        boolean isMultivaluedCustomAttr = false;
        String customAttrDataType = null;

        if (mappedLocalClaim != null) {
            if (mappedLocalClaim.getClaimProperties() != null) {
                for (Map.Entry<String, String> claimProperty : mappedLocalClaim.getClaimProperties().entrySet()) {
                    if (SCIMConfigConstants.MULTIVALUED.equalsIgnoreCase(claimProperty.getKey())) {
                        isMultivaluedCustomAttr = "true".equalsIgnoreCase(claimProperty.getValue());
                    }
                    if (SCIMConfigConstants.DATA_TYPE.equalsIgnoreCase(claimProperty.getKey())) {
                        customAttrDataType = claimProperty.getValue();
                    }
                }
            }

            attribute.setDescription(mappedLocalClaim.getClaimProperty(ClaimConstants.DESCRIPTION_PROPERTY));

            attribute.setRequired(Boolean.parseBoolean(mappedLocalClaim.
                    getClaimProperty(ClaimConstants.REQUIRED_PROPERTY)));

            String readOnlyProperty = mappedLocalClaim.getClaimProperty(ClaimConstants.READ_ONLY_PROPERTY);
            if (Boolean.parseBoolean(readOnlyProperty)) {
                attribute.setMutability(SCIMDefinitions.Mutability.READ_ONLY);
            } else {
                attribute.setMutability(SCIMDefinitions.Mutability.READ_WRITE);
            }
        }

        AttributeSchema attributeSchema = null;
        if (isEnterpriseExtensionAttr || isSystemSchemaAttr) {
            attributeSchema = isEnterpriseExtensionAttr
                    ? SCIMUserSchemaExtensionBuilder.getInstance().getExtensionSchema()
                    .getSubAttributeSchema(attribute.getName())
                    : SCIMSystemSchemaExtensionBuilder.getInstance().getExtensionSchema()
                    .getSubAttributeSchema(attribute.getName());

            if (Objects.nonNull(attributeSchema)) {
                if (attributeSchema.getRequired()) {
                    attribute.setRequired(attributeSchema.getRequired());
                }
                if (attributeSchema.getMutability() != null &&
                        SCIMDefinitions.Mutability.READ_ONLY.equals(attributeSchema.getMutability())) {
                    attribute.setMutability(attributeSchema.getMutability());
                }
            }
        }

        // Fixed schema attributes
        attribute.setCaseExact(false);
        if (attribute instanceof ComplexAttribute) {
            attribute.setType(SCIMDefinitions.DataType.COMPLEX);
        } else if (customAttrDataType != null) {
            attribute.setType(getCustomAttrDataType(customAttrDataType));
        } else if (isEnterpriseExtensionAttr || isSystemSchemaAttr) {
            if (attributeSchema != null && attributeSchema.getType() != null) {
                attribute.setType(attributeSchema.getType());
            } else {
                attribute.setType(SCIMDefinitions.DataType.STRING);
            }

        } else if (isBooleanAttribute(attribute.getName())) {
            attribute.setType(SCIMDefinitions.DataType.BOOLEAN);
        } else {
            attribute.setType(SCIMDefinitions.DataType.STRING);
        }

        attribute.setMultiValued(isMultivaluedCustomAttr ||
                (isMultivaluedAttribute(attribute.getName()) && !isCustomSchemaAttr && !isSystemSchemaAttr));
        attribute.setReturned(SCIMDefinitions.Returned.DEFAULT);
        attribute.setUniqueness(SCIMDefinitions.Uniqueness.NONE);

        if (mappedLocalClaim != null) {
            // Additional schema attributes
            attribute.addAttributeProperty(DISPLAY_NAME_PROPERTY,
                    mappedLocalClaim.getClaimProperty(ClaimConstants.DISPLAY_NAME_PROPERTY));
            attribute.addAttributeProperty(DISPLAY_ORDER_PROPERTY,
                    mappedLocalClaim.getClaimProperty(ClaimConstants.DISPLAY_ORDER_PROPERTY));
            attribute.addAttributeProperty(REGULAR_EXPRESSION_PROPERTY,
                    mappedLocalClaim.getClaimProperty(ClaimConstants.REGULAR_EXPRESSION_PROPERTY));
            // Set length properties.
            if (mappedLocalClaim.getClaimProperty(ClaimConstants.MIN_LENGTH) != null) {
                attribute.addAttributeProperty(ClaimConstants.MIN_LENGTH,
                        mappedLocalClaim.getClaimProperty(ClaimConstants.MIN_LENGTH));
            }
            if (mappedLocalClaim.getClaimProperty(ClaimConstants.MAX_LENGTH) != null) {
                attribute.addAttributeProperty(ClaimConstants.MAX_LENGTH,
                        mappedLocalClaim.getClaimProperty(ClaimConstants.MAX_LENGTH));
            }
            if (mappedLocalClaim.getClaimProperty(ClaimConstants.EXCLUDED_USER_STORES_PROPERTY) != null) {
                attribute.addAttributeProperty(EXCLUDED_USER_STORES_PROPERTY,
                        mappedLocalClaim.getClaimProperty(ClaimConstants.EXCLUDED_USER_STORES_PROPERTY));
            }
            if (mappedLocalClaim.getClaimProperty(ClaimConstants.SHARED_PROFILE_VALUE_RESOLVING_METHOD) != null) {
                attribute.addAttributeProperty(SHARED_PROFILE_VALUE_RESOLVING_METHOD_PROPERTY,
                        mappedLocalClaim.getClaimProperty(ClaimConstants.SHARED_PROFILE_VALUE_RESOLVING_METHOD));
            }
            if (mappedLocalClaim.getClaimProperty(ClaimConstants.SUPPORTED_BY_DEFAULT_PROPERTY) != null) {
                attribute.addAttributeProperty(SUPPORTED_BY_DEFAULT_PROPERTY,
                        mappedLocalClaim.getClaimProperty(ClaimConstants.SUPPORTED_BY_DEFAULT_PROPERTY));
            }
            if (StringUtils.isNotEmpty(mappedLocalClaim.getClaimProperty(ClaimConstants.CANONICAL_VALUES_PROPERTY))) {
                JSONArray canonicalValues =
                        new JSONArray(mappedLocalClaim.getClaimProperty(ClaimConstants.CANONICAL_VALUES_PROPERTY));
                attribute.addAttributeJSONArray(ClaimConstants.CANONICAL_VALUES_PROPERTY, canonicalValues);
            }

            if (StringUtils.isNotEmpty(mappedLocalClaim.getClaimProperty(ClaimConstants.INPUT_FORMAT_PROPERTY))) {
                JSONObject inputFormat =
                        new JSONObject(mappedLocalClaim.getClaimProperty(ClaimConstants.INPUT_FORMAT_PROPERTY));
                attribute.addAttributeJSONProperty(ClaimConstants.INPUT_FORMAT_PROPERTY, inputFormat);
            }

            // Add attribute profile properties.
            for (Map.Entry<String, String> entry: mappedLocalClaim.getClaimProperties().entrySet()) {
                if (StringUtils.startsWith(entry.getKey(), ClaimConstants.PROFILES_CLAIM_PROPERTY_PREFIX)) {
                    addAttributeProfilesProperty(attribute, entry.getKey(), entry.getValue());
                }
            }
        }
    }

    /**
     * Helper method to insert attribute profile-related properties as a JSON object to attribute.
     *
     * @param attribute     Attribute object.
     * @param propertyKey   Key of the property.
     * @param propertyValue Value of the property.
     */
    private void addAttributeProfilesProperty(AbstractAttribute attribute, String propertyKey, String propertyValue) {

        // Example key format: "Profiles.{profileName}.{propertyName}" - Profiles.console.SupportedByDefault.
        String[] propertyKeyParts = propertyKey.split("\\.");
        if (propertyKeyParts.length != 3) {
            return;
        }
        String profileName = propertyKeyParts[1];
        String profileProperty = propertyKeyParts[2];

        JSONObject profilesObject = attribute.getAttributeJSONProperty(ATTRIBUTE_PROFILES_PROPERTY) != null
                ? attribute.getAttributeJSONProperty(ATTRIBUTE_PROFILES_PROPERTY)
                : new JSONObject();

        if (!profilesObject.has(profileName)) {
            profilesObject.put(profileName, new JSONObject());
        }

        JSONObject profileObject = profilesObject.getJSONObject(profileName);
        switch(profileProperty) {
            case ClaimConstants.SUPPORTED_BY_DEFAULT_PROPERTY:
                profileObject.put(SUPPORTED_BY_DEFAULT_PROPERTY, Boolean.parseBoolean(propertyValue));
                break;
            case ClaimConstants.REQUIRED_PROPERTY:
                profileObject.put(SCIMConfigConstants.REQUIRED, Boolean.parseBoolean(propertyValue));
                break;
            case ClaimConstants.READ_ONLY_PROPERTY:
                profileObject.put(SCIMConfigConstants.MUTABILITY, Boolean.parseBoolean(propertyValue)
                        ? SCIMDefinitions.Mutability.READ_ONLY
                        : SCIMDefinitions.Mutability.READ_WRITE);
                break;
            default:
                break;
        }

        attribute.addAttributeJSONProperty(ATTRIBUTE_PROFILES_PROPERTY, profilesObject);
    }

    /**
     * Builds complex attribute schema for default user schema with correct sub attributes using the flat attribute map.
     *
     * @param filteredFlatAttributeMap
     * @return
     */
    private Map<String, Attribute> buildHierarchicalAttributeMapForExtendedSchema(
            Map<String, Attribute> filteredFlatAttributeMap, boolean isEnterpriseExtensionAttr,
            boolean isSystemExtensionAttr) throws CharonException {

        return buildHierarchicalAttributeMap(filteredFlatAttributeMap, isEnterpriseExtensionAttr, isSystemExtensionAttr);
    }

    /**
     * Builds complex attribute schema for enterprise user schema with correct sub attributes using the flat attribute
     * map.
     *
     * @param filteredFlatAttributeMap
     * @return
     */
    private Map<String, Attribute> buildHierarchicalAttributeMapForStandardSchema(Map<String, Attribute>
                                                                                          filteredFlatAttributeMap)
            throws CharonException {

        return buildHierarchicalAttributeMap(filteredFlatAttributeMap, false, false);
    }

    /**
     * Builds complex attribute schema with correct sub attributes using the flat attribute map.
     *
     * @param filteredFlatAttributeMap
     * @return
     */
    private Map<String, Attribute> buildHierarchicalAttributeMap(Map<String, Attribute> filteredFlatAttributeMap,
                                                                 boolean isEnterpriseExtensionAttr, boolean isSystemSchemaAttr)
            throws CharonException {

        Map<String, Attribute> simpleAttributeMap = new HashMap<>();

        Map<String, ComplexAttribute> complexAttributeMap = new HashMap<>();
        for (Map.Entry<String, Attribute> userAttribute : filteredFlatAttributeMap.entrySet()) {
            String attributeName = userAttribute.getKey();
            Attribute attribute = userAttribute.getValue();

            if (attributeName.contains(".")) {
                ComplexAttribute parentAttribute = handleSubAttribute(attribute, filteredFlatAttributeMap,
                        complexAttributeMap, isEnterpriseExtensionAttr, isSystemSchemaAttr);
                complexAttributeMap.put(parentAttribute.getName(), parentAttribute);
            } else {
                simpleAttributeMap.put(attributeName, attribute);
            }
        }
        simpleAttributeMap.putAll(complexAttributeMap);

        return simpleAttributeMap;
    }

    /**
     * Set sub attribute to the correct parent attribute and return complex parent attribute.
     *
     * @param attribute
     * @param flatAttributeMap
     * @param complexAttributeMap
     * @return
     */
    private ComplexAttribute handleSubAttribute(Attribute attribute, Map<String, Attribute> flatAttributeMap,
                                                Map<String, ComplexAttribute> complexAttributeMap,
                                                boolean isEnterpriseExtensionAttr, boolean isSystemSchemaAttr)
            throws CharonException {

        String attributeName = attribute.getName();
        String parentAttributeName = attributeName.substring(0, attributeName.indexOf("."));
        String subAttributeName = attributeName.substring(attributeName.indexOf(".") + 1);

        ComplexAttribute parentAttribute = (ComplexAttribute) flatAttributeMap.get(parentAttributeName);

        if (parentAttribute == null) {
            parentAttribute = complexAttributeMap.get(parentAttributeName);
        }

        if (parentAttribute == null) {
            parentAttribute = new ComplexAttribute(parentAttributeName);
            populateBasicAttributes(null, parentAttribute, isEnterpriseExtensionAttr,
                    isSystemSchemaAttr, false);
            complexAttributeMap.put(parentAttributeName, parentAttribute);
        }

        if (attribute instanceof AbstractAttribute) {
            ((AbstractAttribute) attribute).setName(subAttributeName);
        } else {
            throw new CharonException("Unsupported attribute type");
        }
        parentAttribute.setSubAttribute(attribute);

        return parentAttribute;
    }

    private void logSchemaAttributes(List<Attribute> userSchemaAttributesList) {

        StringBuffer sb = new StringBuffer();
        sb.append("Final user schema attribute list calculated as: [");
        boolean isFirst = true;
        for (Attribute userSchemaAttribute : userSchemaAttributesList) {

            if (!isFirst) {
                sb.append(", ");
            }

            sb.append("{");
            sb.append(userSchemaAttribute.getName());
            sb.append("}");
        }
        sb.append("]");
        log.debug(sb);
    }

    private void validateExtractedDomain(String domainName, String attributeName, String extractedDomain)
            throws BadRequestException, CharonException {

        // Check whether the domain name is equal to the extracted domain name from attribute value.
        if (StringUtils.isNotEmpty(domainName) && StringUtils.isNotEmpty(extractedDomain) && !extractedDomain
                .equalsIgnoreCase(domainName)) {
            throw new BadRequestException(String.format(
                    " Domain name: %s in the domain parameter does not match with the domain name: %s in "
                            + "search attribute value of %s claim.", domainName, extractedDomain,
                    attributeName));
        }

        // Check whether the domain name is an actually existing domain name.
        if (IdentityUtil.getPrimaryDomainName().equals(extractedDomain)) {
            return;
        }

        // Check whether the domain name is an internal or application domain.
        if (isInternalOrApplicationGroup(extractedDomain)) {
            return;
        }

        try {
            org.wso2.carbon.user.api.UserStoreManager userStoreManager = SCIMCommonComponentHolder.getRealmService()
                    .getTenantUserRealm(IdentityTenantUtil.getTenantId(tenantDomain)).getUserStoreManager();
            if (!(userStoreManager instanceof UserStoreManager)) {
                if (log.isDebugEnabled()) {
                    log.debug("Cannot resolve secondary user store domain names as user-store manager: "
                            + userStoreManager.getClass() + ", for the tenant domain: " + tenantDomain + ", is " +
                            "not an instance of " + UserStoreManager.class);
                }
                throw new CharonException("Error while resolving user-store domain for the provided value: "
                        + extractedDomain);
            }
            if (((UserStoreManager) userStoreManager).getSecondaryUserStoreManager(extractedDomain) == null) {
                throw new BadRequestException("The provided domain name: " + extractedDomain + ", must be a valid " +
                        "user-store domain");
            }
        } catch (UserStoreException e) {
            throw resolveError(e, "Unable to retrieve user realm for the tenant domain: " + tenantDomain);
        }
    }

    private void reThrowMutabilityBadRequests(BadRequestException e) throws BadRequestException {

        if (ResponseCodeConstants.MUTABILITY.equals(e.getScimType())) {
            throw e;
        }
    }

    private String removeInternalDomain(String roleName) {

        if (UserCoreConstants.INTERNAL_DOMAIN.equalsIgnoreCase(IdentityUtil.extractDomainFromName(roleName))) {
            return UserCoreUtil.removeDomainFromName(roleName);
        }
        return roleName;
    }

    protected String getUniqueUserID() {

        return UUID.randomUUID().toString();
    }

    /**
     * Method to check wether primary login identifires are enabled.
     *
     * @return boolean value
     */
    private boolean isLoginIdentifiersEnabled() {

        String enableLoginIdentifiers = IdentityUtil
                .getProperty(SCIMCommonConstants.ENABLE_LOGIN_IDENTIFIERS);
        if (StringUtils.isBlank(enableLoginIdentifiers)) {

            // Return false if the user has not enabled the detailed response body.
            return SCIMCommonConstants.DEFAULT_ENABLE_LOGIN_IDENTIFIERS;
        } else {
            return Boolean.parseBoolean(enableLoginIdentifiers);
        }
    }

    /**
     * Method to retrieve primary login identifire claim from identity.xml
     *
     * @return
     */
    private String getPrimaryLoginIdentifierClaim() {

        if (primaryIdentifierClaim == null) {
            primaryIdentifierClaim = IdentityUtil.getProperty(SCIMCommonConstants.PRIMARY_LOGIN_IDENTIFIER_CLAIM);
        }
        return primaryIdentifierClaim;
    }

    /**
     * Method to retrieve the SCIM URI related to the primary login identifier claim.
     *
     * @param node  Expression node containing the filtering the condition.
     * @return SCIM URI for the login identifier.
     * @throws org.wso2.carbon.user.core.UserStoreException if the SCIM URI cannot be retrieves.
     */
    private String getScimUriForPrimaryLoginIdentifier(Node node)
            throws org.wso2.carbon.user.core.UserStoreException {

        String scimClaimUri = ((ExpressionNode) node).getAttributeValue();
        Map<String, String> scimToLocalClaimMappings = SCIMCommonUtils.getSCIMtoLocalMappings();
        String primaryLoginIdentifierClaim = getPrimaryLoginIdentifierClaim();
        if (MapUtils.isNotEmpty(scimToLocalClaimMappings) && StringUtils.isNotBlank(primaryLoginIdentifierClaim)) {
            for (Map.Entry entry : scimToLocalClaimMappings.entrySet()) {
                if (primaryLoginIdentifierClaim.equals(entry.getValue())) {
                    scimClaimUri = (String) entry.getKey();
                }
            }
        }
        return scimClaimUri;
    }

    private void setUserNameWithDomain(Map<String, String> userClaimValues, Map<String, String> attributes,
                                       org.wso2.carbon.user.core.common.User user) {
        if (isLoginIdentifiersEnabled() && StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim())) {
            String primaryLoginIdentifier = userClaimValues.get(getPrimaryLoginIdentifierClaim());
            if (StringUtils.isNotBlank(primaryLoginIdentifier)) {

                attributes.put(SCIMConstants.UserSchemaConstants.USER_NAME_URI,
                        prependDomain(primaryLoginIdentifier));
            } else {
                attributes.put(SCIMConstants.UserSchemaConstants.USER_NAME_URI, prependDomain(user
                        .getDomainQualifiedUsername()));
            }
        } else {
            attributes.put(SCIMConstants.UserSchemaConstants.USER_NAME_URI, prependDomain(user
                    .getDomainQualifiedUsername()));
        }
    }

    private boolean isUserContains(org.wso2.carbon.user.core.common.User coreUser, String user) throws
            org.wso2.carbon.user.core.UserStoreException {

        String primaryLoginIdentifier;
        if (isLoginIdentifiersEnabled() && StringUtils.isNotBlank(getPrimaryLoginIdentifierClaim()) &&
                StringUtils.isNotBlank(primaryLoginIdentifier = carbonUM.getUserClaimValue(coreUser.getUsername(),
                        getPrimaryLoginIdentifierClaim(), null))) {
            if (primaryLoginIdentifier.indexOf(UserCoreConstants.DOMAIN_SEPARATOR) > 0) {
                return user.equalsIgnoreCase(primaryLoginIdentifier.split(UserCoreConstants.DOMAIN_SEPARATOR)[1]);
            }
            return user.equalsIgnoreCase(primaryLoginIdentifier);
        } else {
            String username = coreUser.getUsername();
            if (username.indexOf(UserCoreConstants.DOMAIN_SEPARATOR) > 0) {
                return user.equalsIgnoreCase(username.split(UserCoreConstants.DOMAIN_SEPARATOR)[1]);
            }
            return user.equalsIgnoreCase(username);
        }
    }

    private void filterAttributes(Map<String, String> attributes, List<String> claimsToRemove) {

        attributes.entrySet().removeIf(attribute -> isAClaimToBeRemoved(attribute.getKey(), claimsToRemove));
    }

    private boolean isAClaimToBeRemoved(String claim, List<String> claimsToRemove) {

        return claimsToRemove.stream().anyMatch(claim::startsWith);
    }

    private String getMultivaluedAttributeSeparator(String userStoreDomainName) {

        String multiValuedAttributeSeparator = ",";
        String claimSeparator = carbonUM.getSecondaryUserStoreManager(userStoreDomainName)
                .getRealmConfiguration().getUserStoreProperty(MULTI_ATTRIBUTE_SEPARATOR);
        if (StringUtils.isNotBlank(claimSeparator)) {
            multiValuedAttributeSeparator = claimSeparator;
        }
        return multiValuedAttributeSeparator;
    }

    private List<String> getGroups(UniqueIDUserClaimSearchEntry userClaimSearchEntry) {

        String groups = userClaimSearchEntry.getClaims().get(UserCoreConstants.USER_STORE_GROUPS_CLAIM);
        List<String> groupsList = new ArrayList<>();
        String userStoreDomainName = userClaimSearchEntry.getUser().getUserStoreDomain();
        if (StringUtils.isNotBlank(groups)) {
            String multiValuedAttributeSeparator = getMultivaluedAttributeSeparator(userStoreDomainName);
            groupsList = Arrays.asList(groups.split(multiValuedAttributeSeparator));
        }
        // Add userstore domain to the group names.
        return addDomainToNames(userStoreDomainName, groupsList);
    }

    private List<String> getRoles(List<UniqueIDUserClaimSearchEntry> searchEntries,
                                  org.wso2.carbon.user.core.common.User user) throws CharonException {

        // Because user ID is a UUID there is only one match in the search entries, thus safe to use
        // the `findAny` method with the advantage of a faster search time.
        UniqueIDUserClaimSearchEntry searchEntry = searchEntries.stream().filter(
                entry -> entry.getUser().getUserID().equals(user.getUserID())).findAny().get();
        String roles = searchEntry.getClaims().get(INTERNAL_ROLES_CLAIM);
        List<String> rolesList = new ArrayList<>();
        if (StringUtils.isNotBlank(roles)) {
            String multivaluedAttributeSeparator = getMultivaluedAttributeSeparator(
                    user.getUserStoreDomain());
            rolesList = Arrays.asList(roles.split(multivaluedAttributeSeparator));
        }
        return rolesList;
    }

    /**
     * Return list of attributes in the custom schema of the tenant.
     *
     * @return Return list of attributes.
     * @throws CharonException
     */
    @Override
    public List<Attribute> getCustomUserSchemaAttributes() throws CharonException {

        if (!SCIMCommonUtils.isCustomSchemaEnabled()) {
            if (log.isDebugEnabled()) {
                log.debug("Custom schema is disabled in server level");
            }
            return null;
        }
        List<Attribute> customUserSchemaAttributesList = null;

        Map<ExternalClaim, LocalClaim> scimClaimToLocalClaimMap =
                getMappedLocalClaimsForDialect(getCustomSchemaURI(), tenantDomain);

        Map<String, Attribute> filteredAttributeMap
                = getFilteredSchemaAttributes(scimClaimToLocalClaimMap);
        Map<String, Attribute> hierarchicalAttributeMap =
                buildHierarchicalAttributeMapForExtendedSchema(filteredAttributeMap, false, false);

        customUserSchemaAttributesList = new ArrayList(hierarchicalAttributeMap.values());

        if (log.isDebugEnabled()) {
            logSchemaAttributes(customUserSchemaAttributesList);
        }
        return customUserSchemaAttributesList;
    }

    /**
     * Returns SCIM2 system AttributeSchema of the tenant.
     *
     * @return Returns scim2 system schema
     * @throws CharonException
     */
    @Override
    public AttributeSchema getCustomAttributeSchemaInSystemExtension() throws CharonException {

        if (tenantDomain != null) {
            AttributeSchema schema = SCIMSystemAttributeSchemaCache.getInstance().
                    getSCIMSystemAttributeSchemaByTenant(IdentityTenantUtil.getTenantId(tenantDomain));
            if (schema != null) {
                return schema;
            }
            try {
                return buildSystemSchema(carbonUM.getTenantId());
            } catch (UserStoreException e) {
                throw new CharonException("Error while building scim custom schema", e);
            }
        }
        return null;
    }

    /**
     * Returns SCIM2 Agent AttributeSchema of the tenant if this is an agent flow.
     *
     * @return Returns scim2 agent schema
     * @throws CharonException
     */
    @Override
    public AttributeSchema getCustomAttributeSchemaInAgentExtension() throws CharonException {

        if (tenantDomain != null
                && (Boolean.TRUE.equals(SCIMCommonUtils.getThreadLocalIsSCIMAgentFlow()))) {
            AttributeSchema schema = SCIMAgentAttributeSchemaCache.getInstance()
                    .getSCIMAgentAttributeSchemaByTenant(IdentityTenantUtil.getTenantId(tenantDomain));
            if (schema != null) {
                return schema;
            }
            try {
                return buildAgentSchema(carbonUM.getTenantId());
            } catch (UserStoreException e) {
                throw new CharonException("Error while building scim custom agent schema", e);
            }
        }
        return null;
    }

    /**
     * Returns SCIM2 custom AttributeSchema of the tenant.
     *
     * @return Returns scim2 custom schema
     * @throws CharonException
     */
    @Override
    public AttributeSchema getCustomUserSchemaExtension() throws CharonException {

        if (tenantDomain != null) {
            AttributeSchema schema = SCIMCustomAttributeSchemaCache.getInstance().
                    getSCIMCustomAttributeSchemaByTenant(IdentityTenantUtil.getTenantId(tenantDomain));
            if (schema != null) {
                return schema;
            }
            try {
                return buildCustomSchema(carbonUM.getTenantId());
            } catch (UserStoreException e) {
                throw new CharonException("Error while building scim custom schema", e);
            }
        }
        return null;
    }

    private boolean isResourceLimitReachedError(UserStoreClientException e) {

        String errorCode = e.getErrorCode();
        return SCIMCommonConstants.ERROR_CODE_RESOURCE_LIMIT_REACHED.equals(errorCode);
    }

    private void handleResourceLimitReached() throws ForbiddenException {

        throw new ForbiddenException("Maximum number of allowed users have been reached.", "userLimitReached");
    }

    /**
     * Check whether the given client exception was caused by a tier resource limit (RLS-10001) while creating an
     * agent. Agents live in the agent identity userstore, so the check is scoped to that userstore domain to avoid
     * altering the error responses of regular user creation flows.
     *
     * @param e        Client exception thrown by the user core.
     * @param username Username (with domain) of the user being created.
     * @return true if this is an agent creation blocked by a resource limit.
     */
    private boolean isAgentResourceLimitError(UserStoreClientException e, String username) {

        return SCIMCommonConstants.ERROR_CODE_TIER_RESOURCE_LIMIT_REACHED.equals(e.getErrorCode())
                && StringUtils.equalsIgnoreCase(IdentityUtil.getAgentIdentityUserstoreName(),
                        UserCoreUtil.extractDomainFromName(username));
    }

    private void handleAgentResourceLimitReached() throws ForbiddenException {

        throw new ForbiddenException("Agent application creation failed. Maximum number of allowed applications "
                + "have been reached.", "applicationLimitReached");
    }

    /**
     * Build group from user core group object.
     *
     * @param group Group object returned from the user core.
     * @return Group object.
     * @throws BadRequestException If an error occurred while building the group object.
     * @throws CharonException     If an error occurred while building the group object.
     */
    private Group buildGroup(org.wso2.carbon.user.core.common.Group group) throws BadRequestException, CharonException {

        if (group == null) {
            return null;
        }
        String groupName = group.getGroupName();
        Group scimGroup = new Group();
        if (mandateDomainForUsernamesAndGroupNamesInResponse()) {
            groupName = prependDomain(groupName);
            scimGroup.setDisplayName(groupName);
        } else if (mandateDomainForGroupNamesInGroupsResponse()) {
            groupName = prependDomain(groupName);
            scimGroup.setDisplayName(groupName);
        } else {
            scimGroup.setDisplayName(groupName);
        }
        scimGroup.setId(group.getGroupID());
        if (StringUtils.isBlank(group.getLocation())) {
            // Location has not been sent from the user core. Therefore, we need to use the group id to build location.
            scimGroup.setLocation(SCIMCommonUtils.getSCIMGroupURL(group.getGroupID()));
        } else {
            scimGroup.setLocation(group.getLocation());
        }
        // Validate dates.
        if (StringUtils.isNotBlank(group.getCreatedDate())) {
            scimGroup.setCreatedInstant(Date.from(AttributeUtil.parseDateTime(group.getCreatedDate())).toInstant());
        } else {
            if (log.isDebugEnabled()) {
                log.debug("Group created date is not specified for group: " + groupName);
            }
        }
        if (StringUtils.isNotBlank(group.getLastModifiedDate())) {
            scimGroup.setLastModifiedInstant(
                    Date.from(AttributeUtil.parseDateTime(group.getLastModifiedDate())).toInstant());
        } else {
            if (log.isDebugEnabled()) {
                log.debug("Group last modified date is not specified for group: " + groupName);
            }
        }
        return scimGroup;
    }

    private List<String> addDomainToNames(String userStoreDomainName, List<String> groupsList) {

        return groupsList.stream().map(groupName -> UserCoreUtil.addDomainToName(groupName, userStoreDomainName))
                .collect(Collectors.toList());
    }

    /**
     * Publish event for credential updates.
     *
     * @param user      User object.
     * @param eventName Name of the event.
     * @param isAdminUpdate   Indicates whether the user is an admin.
     * @throws BadRequestException If the request is invalid.
     * @throws UserStoreException  If an error occurs related to the user store.
     * @throws CharonException     If an error occurs during the event handling.
     */
    private void publishEvent(User user, String eventName, boolean isAdminUpdate)
            throws BadRequestException, UserStoreException, CharonException {

        HashMap<String, Object> properties = new HashMap<>();
        properties.put(IdentityEventConstants.EventProperty.USER_NAME,
                UserCoreUtil.removeDomainFromName(user.getUsername()));
        properties.put(IdentityEventConstants.EventProperty.TENANT_DOMAIN, tenantDomain);
        properties.put(IdentityEventConstants.EventProperty.TENANT_ID, carbonUM.getTenantId());
        properties.put(IdentityEventConstants.EventProperty.USER_STORE_DOMAIN,
                IdentityUtil.extractDomainFromName(user.getUsername()));
        properties.put(IdentityEventConstants.EventProperty.CREDENTIAL, user.getPassword());
        if (isAdminUpdate) {
            properties.put(IdentityEventConstants.EventProperty.SCENARIO,
                    IdentityEventConstants.EventProperty.Scenario.ScenarioTypes.POST_CREDENTIAL_UPDATE_BY_ADMIN);
        } else {
            properties.put(IdentityEventConstants.EventProperty.SCENARIO,
                    IdentityEventConstants.EventProperty.Scenario.ScenarioTypes.POST_CREDENTIAL_UPDATE_BY_USER);
        }

        Event identityMgtEvent = new Event(eventName, properties);
        try {
            SCIMCommonComponentHolder.getIdentityEventService().handleEvent(identityMgtEvent);
        } catch (IdentityEventException e) {
            throw new BadRequestException("Error occurred publishing event", ResponseCodeConstants.INVALID_VALUE);
        }
    }

    private void publishEventOnUserRegistrationFailure(User user, String errorCode, String errorMessage,
                                                       Map<String, String> claims) {

        HashMap<String, Object> properties = new HashMap<>();
        properties.put(IdentityEventConstants.EventProperty.ERROR_CODE, errorCode);
        properties.put(IdentityEventConstants.EventProperty.ERROR_MESSAGE, errorMessage);

        if (user != null) {
            properties.put(IdentityEventConstants.EventProperty.USER_ID, user.getId());
        }
        properties.put(IdentityEventConstants.EventProperty.USER_CLAIMS, claims);
        properties.put(IdentityEventConstants.EventProperty.TENANT_DOMAIN, tenantDomain);
        properties.put(IdentityEventConstants.EventProperty.TENANT_ID, PrivilegedCarbonContext
                .getThreadLocalCarbonContext().getTenantId());

        Event identityMgtEvent = new Event(IdentityEventConstants.Event.USER_REGISTRATION_FAILED, properties);

        try {
            SCIMCommonComponentHolder.getIdentityEventService().handleEvent(identityMgtEvent);
        } catch (IdentityEventException e) {
            log.warn("Error occurred publishing event " + IdentityEventConstants.Event.USER_REGISTRATION_FAILED, e);
        }
    }

    private void publishEventOnUserRegistrationSuccess(User user, Map<String, String> claims, String tenantDomain,
                                                       String userStoreDomainName) {

        HashMap<String, Object> properties = new HashMap<>();

        if (user != null) {
            properties.put(IdentityEventConstants.EventProperty.USER_ID, user.getId());
            try {
                properties.put(IdentityEventConstants.EventProperty.USER_NAME, user.getUserName());
            } catch (CharonException e) {
                log.debug("Error while retrieving user name for user: " + user.getId(), e);
            }
        }
        properties.put(IdentityEventConstants.EventProperty.USER_CLAIMS, claims);
        properties.put(IdentityEventConstants.EventProperty.TENANT_DOMAIN, tenantDomain);
        properties.put(IdentityEventConstants.EventProperty.USER_STORE_DOMAIN, userStoreDomainName);
        properties.put(IdentityEventConstants.EventProperty.TENANT_ID, PrivilegedCarbonContext
                .getThreadLocalCarbonContext().getTenantId());

        Event identityMgtEvent = new Event(IdentityEventConstants.Event.USER_REGISTRATION_SUCCESS, properties);

        try {
            SCIMCommonComponentHolder.getIdentityEventService().handleEvent(identityMgtEvent);
        } catch (IdentityEventException e) {
            log.warn("Error occurred publishing event " + IdentityEventConstants.Event.USER_REGISTRATION_SUCCESS, e);
        }
    }

    private void publishUserProfileUpdateEvent(User user, Map<String, String> userClaimsAdded,
                                               Map<String, String> userClaimsAddedAndModified,
                                               Map<String, String> userClaimsDeleted,
                                               Map<String, String> oldClaimList) {

        HashMap<String, Object> properties = new HashMap<>();

        String userStoreDomain;
        if (user != null) {
            properties.put(IdentityEventConstants.EventProperty.USER_ID, user.getId());
            userStoreDomain = IdentityUtil.extractDomainFromName(user.getUsername());
        } else {
            userStoreDomain = getPrimaryUserStoreDomain();
        }

        Map<String, String> userClaimsModified = new HashMap<>(userClaimsAddedAndModified);
        if (MapUtils.isNotEmpty(userClaimsAdded) && MapUtils.isNotEmpty(userClaimsModified)) {
            userClaimsModified.keySet().removeAll(userClaimsAdded.keySet());
        }

        // Filter out email and mobile claims if verification on update is enabled and not already verified.
        Map<String, String> filteredClaimsAdded = filterVerificationClaims(userClaimsAdded, oldClaimList,
                userClaimsAddedAndModified, userStoreDomain);
        Map<String, String> filteredClaimsModified = filterVerificationClaims(userClaimsModified, oldClaimList,
                userClaimsAddedAndModified, userStoreDomain);
        Map<String, String> filteredClaimsDeleted = filterVerificationClaims(userClaimsDeleted, oldClaimList,
                userClaimsAddedAndModified, userStoreDomain);

        if (MapUtils.isEmpty(filteredClaimsAdded) && MapUtils.isEmpty(filteredClaimsModified)
                && MapUtils.isEmpty(filteredClaimsDeleted)) {
            log.debug("No claims to be published in the user profile update event.");
            return;
        }

        properties.put(IdentityEventConstants.EventProperty.USER_CLAIMS_ADDED, filteredClaimsAdded);
        properties.put(IdentityEventConstants.EventProperty.USER_CLAIMS_MODIFIED, filteredClaimsModified);
        properties.put(IdentityEventConstants.EventProperty.USER_CLAIMS_DELETED, filteredClaimsDeleted);
        properties.put(IdentityEventConstants.EventProperty.TENANT_DOMAIN, tenantDomain);
        properties.put(IdentityEventConstants.EventProperty.TENANT_ID, PrivilegedCarbonContext
                .getThreadLocalCarbonContext().getTenantId());
        properties.put(IdentityEventConstants.EventProperty.USER_ID, user.getId());
        properties.put(IdentityEventConstants.EventProperty.USER_NAME,
                UserCoreUtil.removeDomainFromName(user.getUsername()));
        properties.put(IdentityEventConstants.EventProperty.USER_STORE_DOMAIN, userStoreDomain);

        Event identityMgtEvent = new Event(IdentityEventConstants.Event.POST_USER_PROFILE_UPDATE, properties);

        try {
            SCIMCommonComponentHolder.getIdentityEventService().handleEvent(identityMgtEvent);
        } catch (IdentityEventException e) {
            log.error("Error occurred publishing event POST_USER_PROFILE_UPDATE", e);
        }
    }

    /**
     * Filter out email and mobile claims from the given claims map if verification on update is enabled.
     * Email and mobile claims are not filtered if they are already present in the verified claims list.
     *
     * @param claims          The claims map to filter.
     * @param oldClaimList    The existing user claims.
     * @param claimsToCheck   The claims being updated (to check for email/mobile values).
     * @param userStoreDomain The user store domain.
     * @return Filtered claims map with email/mobile claims removed if verification is enabled and not verified.
     */
    private Map<String, String> filterVerificationClaims(Map<String, String> claims, Map<String, String> oldClaimList,
                                                         Map<String, String> claimsToCheck, String userStoreDomain) {

        if (MapUtils.isEmpty(claims)) {
            return claims;
        }

        Map<String, String> filteredClaims = new HashMap<>(claims);

        if (isEmailVerificationOnUpdateEnabled(tenantDomain)) {
            if (claimsToCheck.containsKey(EMAIL_ADDRESS_CLAIM_URI)) {
                // Remove email claim if email verification on update is enabled and email is not already verified.
                String newEmailValue = claimsToCheck.get(EMAIL_ADDRESS_CLAIM_URI);
                if (StringUtils.isNotEmpty(newEmailValue) &&
                        !isValueAlreadyVerified(newEmailValue, oldClaimList.get(VERIFIED_EMAIL_ADDRESSES_CLAIM_URI),
                                userStoreDomain)) {
                    filteredClaims.remove(EMAIL_ADDRESS_CLAIM_URI);
                }
            } else if (claimsToCheck.containsKey(VERIFIED_EMAIL_ADDRESSES_CLAIM_URI)) {
                // Remove the verified emails claim if it is being updated.
                String newEmailValue = claimsToCheck.get(VERIFIED_EMAIL_ADDRESSES_CLAIM_URI);
                if (StringUtils.isNotEmpty(newEmailValue)) {
                    filteredClaims.remove(VERIFIED_EMAIL_ADDRESSES_CLAIM_URI);
                }
            }
        }

        if (isMobileVerificationOnUpdateEnabled(tenantDomain)) {
            if (claimsToCheck.containsKey(MOBILE_CLAIM_URI)) {
                // Remove mobile claim if mobile verification on update is enabled and mobile is not already verified.
                String newMobileValue = claimsToCheck.get(MOBILE_CLAIM_URI);
                if (StringUtils.isNotEmpty(newMobileValue) &&
                        !isValueAlreadyVerified(newMobileValue, oldClaimList.get(VERIFIED_MOBILE_NUMBERS_CLAIM_URI),
                                userStoreDomain)) {
                    filteredClaims.remove(MOBILE_CLAIM_URI);
                }
            } else if (claimsToCheck.containsKey(VERIFIED_MOBILE_NUMBERS_CLAIM_URI)) {
                // Remove the verified mobile numbers claim if it is being updated.
                String newEmailValue = claimsToCheck.get(VERIFIED_MOBILE_NUMBERS_CLAIM_URI);
                if (StringUtils.isNotEmpty(newEmailValue)) {
                    filteredClaims.remove(VERIFIED_MOBILE_NUMBERS_CLAIM_URI);
                }
            }
        }

        return filteredClaims;
    }

    /**
     * Check if a value is already present in the verified values list.
     *
     * @param value           The value to check (email or mobile).
     * @param verifiedValues  The separator-delimited list of verified values.
     * @param userStoreDomain The user store domain to get the correct separator.
     * @return true if the value is already verified, false otherwise.
     */
    private boolean isValueAlreadyVerified(String value, String verifiedValues, String userStoreDomain) {

        if (StringUtils.isBlank(value) || StringUtils.isBlank(verifiedValues)) {
            return false;
        }

        String separator = getMultivaluedAttributeSeparator(userStoreDomain);

        List<String> verifiedList = Arrays.asList(verifiedValues.split(separator));
        return verifiedList.stream()
                .map(String::trim)
                .anyMatch(verifiedValue -> verifiedValue.equalsIgnoreCase(value.trim()));
    }

    /**
     * Mask the given value if it is required.
     *
     * @param value Value to be masked.
     * @return Masked/unmasked value.
     */
    private String maskIfRequired(String value) {

        return LoggerUtils.isLogMaskingEnable ? LoggerUtils.getMaskedContent(value) : value;
    }

    /**
     * This method retrieves the count of users based on the filter query without depending on pagination params.
     *
     * @param node       Filter condition tree.
     * @param offset     Starting index of the count.
     * @param maxLimit   The maximum number of users to be counted.
     * @param domainName Domain that the filter should perform. If empty, filtering is applied to all available domains.
     * @return The count of users that match the filtering conditions.
     * @throws CharonException     Error while filtering the users.
     * @throws BadRequestException Domain miss match in domain parameter and attribute value.
     */
    private int getFilteredUsersCount(Node node, int offset, int maxLimit, String domainName)
            throws CharonException, BadRequestException {

        if (!SCIMCommonUtils.isGroupBasedUserFilteringImprovementsEnabled()) {
            return filterUsersByGroup(node, offset, maxLimit, null, null, domainName).size();
        }
        return getFilteredUsersCountBasedOnDomain(node, offset, maxLimit, domainName);
    }

    /**
     * Retrieves the count of filtered users based on domain scope.
     * If domain name is provided, filters within that specific domain.
     * Otherwise, filters across all available domains.
     *
     * @param node       Filter condition tree.
     * @param offset     Starting index of the count.
     * @param maxLimit   The maximum number of users to be counted.
     * @param domainName Domain that the filter should perform. If empty, filtering is applied to all available domains.
     * @return The count of users that match the filtering conditions.
     * @throws CharonException     Error while filtering the users.
     * @throws BadRequestException Domain miss match in domain parameter and attribute value.
     */
    private int getFilteredUsersCountBasedOnDomain(Node node, int offset, int maxLimit, String domainName)
            throws CharonException, BadRequestException {

        if (StringUtils.isNotEmpty(domainName)) {
            Condition condition = createConditionForSingleAttributeFilter(domainName, node);
            return getFilteredUserCountFromSingleDomain(condition, offset, maxLimit, domainName);
        } else {
            return getFilteredUserCountFromMultipleDomains(node, offset, maxLimit, null);
        }
    }

    /**
     * Retrieves the count of users from multiple domains based on the specified filtering conditions, limit, and offset.
     *
     * @param node                     Expression or Operation node.
     * @param offset                   The starting index for counting users.
     * @param limit                    The maximum number of users to consider.
     * @param conditionForListingUsers Condition for listing users when the function is used to list users
     *                                 except for filtering. For filtering this value should be set to NULL.
     * @return The total count of users that match the filtering conditions across all specified domains.
     * @throws CharonException     Error while filtering the users.
     * @throws BadRequestException Domain miss match in domain parameter and attribute value.
     */
    private int getFilteredUserCountFromMultipleDomains(Node node, int offset, int limit,
                                                        Condition conditionForListingUsers)
            throws CharonException, BadRequestException {

        // Filter users when the domain is not set in the request. Then filter through multiple domains.
        String[] userStoreDomainNames = getDomainNames();
        int filteredUsersCount = 0;

        Condition condition;
        for (String userStoreDomainName : userStoreDomainNames) {

            // Check for a user listing scenario. (For filtering this value will be set to NULL)
            if (conditionForListingUsers == null) {

                if (isLoginIdentifiersEnabled() && SCIMConstants.UserSchemaConstants.USER_NAME_URI
                        .equals(((ExpressionNode) node).getAttributeValue())) {
                    try {
                        ((ExpressionNode) node).setAttributeValue(getScimUriForPrimaryLoginIdentifier(node));
                    } catch (org.wso2.carbon.user.core.UserStoreException e) {
                        throw new CharonException("Error in retrieving scim to local mappings.", e);
                    }
                }
                // Create filter condition for each domain for single attribute filter.
                condition = createConditionForSingleAttributeFilter(userStoreDomainName, node);
            } else {
                condition = conditionForListingUsers;
            }

            // Filter users for given condition and domain.
            try {
                filteredUsersCount +=
                        getFilteredUserCountFromSingleDomain(condition, offset, limit, userStoreDomainName);
            } catch (CharonException e) {
                log.error("Error occurred while getting the filtered users count for domain: " + userStoreDomainName,
                        e);
            }
        }
        return filteredUsersCount;
    }

    /**
     * Retrieves the count of users from a single domain based on the specified filtering condition, limit, and offset.
     *
     * @param condition  The filtering condition to be applied.
     * @param offset     The starting index of the count.
     * @param limit      The maximum number of users to consider.
     * @param domainName The domain in which to search for users.
     * @return The count of users that match the filtering conditions within the specified domain.
     * @throws CharonException     Error while filtering the users.
     * @throws BadRequestException Domain miss match in domain parameter and attribute value.
     */
    private int getFilteredUserCountFromSingleDomain(Condition condition, int offset, int limit, String domainName)
            throws CharonException, BadRequestException {

        if (log.isDebugEnabled()) {
            log.debug(String.format("Getting the filtered users count in domain : %s with limit: %d and offset: %d.",
                    domainName, limit, offset));
        }
        try {
            return carbonUM.getUsersCount(condition, domainName, UserCoreConstants.DEFAULT_PROFILE, limit, offset,
                    removeDuplicateUsersInUsersResponseEnabled);
        } catch (UserStoreException e) {
            // Sometimes client exceptions are wrapped in the super class.
            // Therefore checking for possible client exception.
            Throwable rootCause = ExceptionUtils.getRootCause(e);
            String errorMessage = String.format(
                    "Error while retrieving filtered users count for the domain: %s with limit: %d and offset: %d. %s",
                    domainName, limit, offset, rootCause != null ? rootCause.getMessage() : e.getMessage());
            if (log.isDebugEnabled()) {
                log.debug(errorMessage, e);
            }
            if (e instanceof UserStoreClientException || rootCause instanceof UserStoreClientException) {
                throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_VALUE);
            } else {
                throw new CharonException(errorMessage, e);
            }
        }
    }

    /**
     * This method retrieves the count of users based on multi-attribute filtering.
     *
     * @param node       Filter condition tree.
     * @param offset     Starting index of the count.
     * @param domainName Domain that the filter should perform. If empty, filtering is applied to all available domains.
     * @param maxLimit   The maximum number of users to be counted.
     * @return The count of users that match the filtering conditions.
     * @throws CharonException     Error while filtering the users.
     * @throws BadRequestException Domain miss match in domain parameter and attribute value.
     */
    private int getMultiAttributeFilteredUsersCount(Node node, int offset, String domainName, int maxLimit)
            throws CharonException, BadRequestException {

        int filteredUsersCount = 0;
        if (StringUtils.isNotEmpty(domainName)) {
            filteredUsersCount +=
                    getMultiAttributeFilteredUsersCountFromSingleDomain(node, offset, domainName, maxLimit);
        } else {
            AbstractUserStoreManager tempCarbonUM = carbonUM;
            // If domain name are not given, then perform filtering on all available user stores.
            while (tempCarbonUM != null && maxLimit > 0) {
                domainName = tempCarbonUM.getRealmConfiguration().getUserStoreProperty(UserCoreConstants.RealmConfig.
                                PROPERTY_DOMAIN_NAME);
                filteredUsersCount +=
                        getMultiAttributeFilteredUsersCountFromSingleDomain(node, offset, domainName, maxLimit);
                // If secondary user store manager assigned to carbonUM then global variable carbonUM will contains the
                // secondary user store manager.
                tempCarbonUM = (AbstractUserStoreManager) tempCarbonUM.getSecondaryUserStoreManager();
            }
        }
        return filteredUsersCount;
    }

    /**
     * This method retrieves the count of users based on multi-attribute filtering.
     *
     * @param node       Filter condition tree.
     * @param offset     Starting index of the count.
     * @param domainName Domain that the filter should perform.
     * @param limit      The number of users to be counted.
     * @return The count of users that match the filtering conditions.
     * @throws CharonException     Error while filtering the users.
     * @throws BadRequestException Domain miss match in domain parameter and attribute value.
     */
    private int getMultiAttributeFilteredUsersCountFromSingleDomain(Node node, int offset, String domainName, int limit)
            throws CharonException, BadRequestException {

        if (log.isDebugEnabled()) {
            log.debug(String.format(
                    "Getting users count filtered by multi attributes in domain : %s with limit: %d and offset: %d.",
                    domainName, limit, offset));
        }
        Map<String, String> attributes = getAllAttributes(domainName);
        Condition condition = getCondition(node, attributes);
        return getFilteredUserCountFromSingleDomain(condition, offset, limit, domainName);
    }

    /**
     * Method to update the offset when iterating a filter across all domains with multi attribute filter.
     *
     * @param node       Condition node of the multi attribute filter
     * @param offset     Starting index
     * @param sortBy     Sort by
     * @param sortOrder  Sort order
     * @param domainName Domain to be filtered
     * @return New calculated offset
     * @throws CharonException Error while filtering the domain from index 1 to offset
     */
    private int calculateOffsetForMultiAttributeFilter(Node node, int offset, String sortBy, String sortOrder,
                                                       String domainName) throws CharonException, BadRequestException {

        if (log.isDebugEnabled()) {
            log.debug(String.format("Checking for number of matches from the beginning to the original offset: %d for "
                    + "the same filter and updating the new offset.", offset));
        }
        // Starting index of the filter
        int initialOffset = 1;

        // Checking the number of matches till the original offset.
        boolean paginationRequest = false;
        int skippedUserCount = getFilteredUsersFromMultiAttributeFiltering(node, initialOffset, offset, sortBy,
                sortOrder, domainName, paginationRequest).getFilteredUsers().size();

        // Calculate the new offset and return
        return offset - skippedUserCount;
    }

    private boolean checkIterateOverDomainRequired(int limit, PaginatedUserResponse paginatedUserResponse) {

        /* When paginated user response contains total result, need to iterate over all the user stores and accumulate
           total matching user count as total count is not calculated afterward. */
        if (paginatedUserResponse.getTotalResults() > 0) {
            return true;
        }

        // When required users are retrieved and limit is set to zero, skip iterating the user stores.
        return limit > 0;
    }

    /**
     * Method to get the scim attributes mapped to a single local claim.
     *
     * @return Map of scim attributes mapped to a single local claim.
     * @throws CharonException
     */
    public Map<String, String> getSyncedUserAttributes() throws CharonException {

        try {
            Map<String, String> scimToLocalMappings = SCIMCommonUtils.getSCIMtoLocalMappings();
            Map<String, List<String>> localToScimMappings = new HashMap<>();
            Map<String, String> syncedAttributes = new HashMap<>();

            boolean enableSCIMEnterpriseUser =
                    Boolean.parseBoolean(IdentityUtil.getProperty(SCIMCommonConstants.ENABLE_SCIM_ENTERPRISE_USER));

            String extensionSchemaName = SCIMUserSchemaExtensionBuilder.getInstance().getExtensionSchema()
                    .getName();
            String extensionSchemaURI = SCIMUserSchemaExtensionBuilder.getInstance().getExtensionSchema()
                    .getURI();

            boolean isExtensionSchemaNameChanged = enableSCIMEnterpriseUser &&
                    SCIM_LEGACY_ENTERPRISE_USER.equals(extensionSchemaName) &&
                    !StringUtils.equals(extensionSchemaName, extensionSchemaURI);

            scimToLocalMappings.forEach((scimAttribute, localAttribute) -> {
                localToScimMappings.computeIfAbsent(localAttribute, k -> new ArrayList<>()).add(scimAttribute);
                if (isExtensionSchemaNameChanged && scimAttribute.startsWith(extensionSchemaURI)) {
                    localToScimMappings.get(localAttribute).add(scimAttribute.replace(extensionSchemaURI + ":",
                            extensionSchemaName + "."));
                }
            });

            localToScimMappings.values().stream()
                    .filter(scimAttributes -> scimAttributes.size() > 1)
                    .forEach(scimAttributes -> {
                        for (int i = 0; i < scimAttributes.size(); i++) {
                            for (int j = i + 1; j < scimAttributes.size(); j++) {
                                syncedAttributes.put(scimAttributes.get(i), scimAttributes.get(j));
                                syncedAttributes.put(scimAttributes.get(j), scimAttributes.get(i));
                            }
                        }
                    });

            return syncedAttributes;
        } catch (org.wso2.carbon.user.core.UserStoreException e) {
            throw new CharonException("Error while retrieving scim to local mappings.", e);
        }
    }

    private String getPrimaryUserStoreDomain() {

        String primaryUSDomain = carbonUM.getRealmConfiguration().getUserStoreProperty(UserCoreConstants.
                RealmConfig.PROPERTY_DOMAIN_NAME);
        if (StringUtils.isEmpty(primaryUSDomain)) {
            primaryUSDomain = UserCoreConstants.PRIMARY_DEFAULT_DOMAIN_NAME;
        }
        return primaryUSDomain;
    }

    /**
     * Checks whether the given set of claim URIs contains at least one claim
     * that is not related to account management flow initiation(USER_ACCOUNT_MANAGEMENT_FLOW_CLAIMS)
     * or verification triggering(VERIFICATION_TRIGGERING_CLAIMS).
     * Any claim not part of USER_ACCOUNT_MANAGEMENT_FLOW_CLAIMS or VERIFICATION_TRIGGERING_CLAIMS is considered
     * a user profile claim.
     *
     * @param claimUris Set of claim URIs to evaluate.
     * @return true if at least one claim is a user profile claim; false otherwise.
     */
    private boolean containsNonAccountStateOrNonVerificationClaim(Set<String> claimUris) {

        if (CollectionUtils.isEmpty(claimUris)) {
            return false;
        }

        // If any claim URI is not part of USER_ACCOUNT_MANAGEMENT_FLOW_CLAIMS, or VERIFICATION_TRIGGERING_CLAIMS
        // it is considered a user profile claim. In that case, return true.

        for (String claimUri : claimUris) {
            if (!isAccountStateManagementFlowClaim(claimUri) && !isVerificationTriggeringClaim(claimUri)) {
                return true;
            }
        }

        return false;
    }

    private boolean isAccountStateManagementFlowClaim(String claimUri) {

        if (StringUtils.isEmpty(claimUri)) {
            return false;
        }
        return USER_ACCOUNT_STATE_MANAGEMENT_FLOW_CLAIMS.contains(claimUri);
    }

    private boolean isVerificationTriggeringClaim(String claimUri) {

        if (StringUtils.isEmpty(claimUri)) {
            return false;
        }
        return VERIFICATION_TRIGGERING_CLAIMS.contains(claimUri);
    }

    /**
     * Determines whether the registration is complete based on the provided claim map.
     * The method checks for the presence of flow initiator claims (e.g., 'askPassword' or 'verifyEmail') and
     * evaluates their values  to identify complete registrations. It also verifies account management-related claims
     * (e.g., 'accountLocked' or 'accountDisabled') whose values, when true, indicate that the registration
     * has not been completed.
     * For example:
     * - If the 'askPassword' claim is true, the registration is considered incomplete.
     * - If the 'accountDisabled' claim is true, the registration is considered incomplete.
     *
     * @param claimMap A map containing user claims and their values.
     * @return {@code true} if the registration is complete; {@code false} otherwise.
     */
    private boolean isCompleteRegistrationFlow(Map<String, String> claimMap) {

        // Ideally claimMap cannot be empty at this point. If claim map is empty, it shouls have gone with 400
        // before reaching this point.
        if (MapUtils.isEmpty(claimMap)) {
            return false;
        }

        Set<String> claimUris = claimMap.keySet();
        try {
            for (String claimUri : claimUris) {
                if ((SCIMCommonUtils.isFlowInitiatorClaim(claimUri) || isAccountStateManagementFlowClaim(claimUri)) &&
                        Boolean.parseBoolean(claimMap.get(claimUri))) {
                    return false;
                }
            }
        } catch (org.wso2.carbon.user.core.UserStoreException e) {
            log.warn("Error while retrieving claim metadata. " + e);
        }
        return true;
    }

    private boolean enterAccountManagementSubFlow(Map<String, String> userClaims) {

        if (userClaims == null || userClaims.isEmpty()) {
            return false;
        }

        // Check account disabled claim first (prioritized)
        String disabledClaimValue = userClaims.get(ACCOUNT_DISABLED_CLAIM_URI);
        if (StringUtils.isNotBlank(disabledClaimValue)) {
            boolean isDisabled = Boolean.parseBoolean(disabledClaimValue);
            return enterSubFlow(isDisabled ? Flow.Name.USER_ACCOUNT_DISABLE : Flow.Name.USER_ACCOUNT_ENABLE);
        }

        // Check account locked claim if disabled claim not present
        String lockedClaimValue = userClaims.get(ACCOUNT_LOCKED_CLAIM_URI);
        if (StringUtils.isNotBlank(lockedClaimValue)) {
            boolean isLocked = Boolean.parseBoolean(lockedClaimValue);
            return enterSubFlow(isLocked ? Flow.Name.USER_ACCOUNT_LOCK : Flow.Name.USER_ACCOUNT_UNLOCK);
        }

        return false;
    }

    /**
     * Enters a sub-flow within the current identity context.
     * The initial flow should be entered from the classes in org.wso2.carbon.identity.scim2.provider.resources package.
     *
     * @param flowName The name of the sub-flow to enter.
     * @return true if the sub-flow was successfully entered; false otherwise.
     */
    private boolean enterSubFlow(Flow.Name flowName) {

        Flow existingFlow = IdentityContext.getThreadLocalIdentityContext().getCurrentFlow();
        if (existingFlow == null) {
            log.warn("No existing flow found in the identity context. Cannot enter sub-flow: " +
                    flowName);
            return false;
        }

        Flow flow;
        if (Flow.isCredentialFlow(flowName)) {
            flow = new Flow.CredentialFlowBuilder()
                    .name(flowName)
                    .initiatingPersona(existingFlow.getInitiatingPersona())
                    .credentialType(Flow.CredentialType.PASSWORD)
                    .build();
        } else {
            flow = new Flow.Builder()
                    .name(flowName)
                    .initiatingPersona(existingFlow.getInitiatingPersona())
                    .build();
        }
        IdentityContext.getThreadLocalIdentityContext().enterFlow(flow);
        return true;
    }

    private UsersGetResponse filterUsersBySingleAttributeOfRoles(ExpressionNode node,
                                                                 Map<String, Boolean> requiredAttributes, int offset,
                                                                 int limit, String sortBy, String sortOrder,
                                                                 String domainName)
            throws CharonException, BadRequestException {

        List<User> filteredUsers = new ArrayList<>();
        String tenantDomain = PrivilegedCarbonContext.getThreadLocalCarbonContext().getTenantDomain();
        RoleManagementService roleManagementService = SCIMCommonComponentHolder.getRoleManagementServiceV2();

        String attribute = node.getAttributeValue().replace(SCIMConstants.UserSchemaConstants.ROLES_URI + ".",
                StringUtils.EMPTY);
        String filter = attribute + " " + node.getOperation() + " " + node.getValue();

        if (log.isDebugEnabled()) {
            log.debug(String.format("Filtering users by single attribute of roles with filter: %s, limit: %d, " +
                            "offset: %d, domain: %s", filter, limit, offset, domainName));
        }

        try {
            List<UserBasicInfo> userBasicInfoList = roleManagementService.getUserListOfRoles(filter, limit, offset,
                    sortBy, sortOrder, tenantDomain, domainName);
            Set<org.wso2.carbon.user.core.common.User> users = new LinkedHashSet<>();
            for (UserBasicInfo userBasicInfo : userBasicInfoList) {
                org.wso2.carbon.user.core.common.User user =
                        new org.wso2.carbon.user.core.common.User(userBasicInfo.getId());
                user.setUsername(UserCoreUtil.removeDomainFromName(userBasicInfo.getName()));
                user.setUserStoreDomain(UserCoreUtil.extractDomainFromName(userBasicInfo.getName()));
                users.add(user);
            }
            filteredUsers.addAll(getFilteredUserDetails(users, requiredAttributes));
            int totalResults = roleManagementService.getUserCountOfRoles(filter, tenantDomain, domainName);
            return getDetailedUsers(filteredUsers, totalResults);
        } catch (IdentityRoleManagementClientException e) {
            throw new BadRequestException(e.getMessage(), ResponseCodeConstants.INVALID_FILTER);
        } catch (IdentityRoleManagementException e) {
            throw new CharonException(e.getMessage(), e);
        }
    }

    /**
     * Check if email verification on update is enabled.
     *
     * @param userTenantDomain The tenant domain of the user.
     * @return true if email verification on update is enabled, false otherwise.
     */
    private boolean isEmailVerificationOnUpdateEnabled(String userTenantDomain) {

        try {
            return Boolean.parseBoolean(getConnectorConfig(
                    IdentityRecoveryConstants.ConnectorConfig.ENABLE_EMAIL_VERIFICATION_ON_UPDATE, userTenantDomain));
        } catch (IdentityEventException e) {
            log.error("Error while retrieving email verification on update config for tenant: " + userTenantDomain, e);
        }
        return false;
    }

    /**
     * Check if mobile verification on update is enabled.
     *
     * @param userTenantDomain The tenant domain of the user.
     * @return true if mobile verification on update is enabled, false otherwise.
     */
    private boolean isMobileVerificationOnUpdateEnabled(String userTenantDomain) {

        try {
            return Boolean.parseBoolean(getConnectorConfig(
                    IdentityRecoveryConstants.ConnectorConfig.ENABLE_MOBILE_NUM_VERIFICATION_ON_UPDATE, userTenantDomain));
        } catch (IdentityEventException e) {
            log.error("Error while retrieving email verification on update config for tenant: "
                    + userTenantDomain, e);
        }
        return false;
    }

    /**
     * Blocks password updates through the SCIM2 Me endpoint when the tenant compatibility setting
     * to disable this operation is enabled.
     *
     * @throws BadRequestException If password updates are disabled for the SCIM2 Me endpoint.
     */
    private void blockScim2MePasswordUpdateIfRequired() throws BadRequestException {

        CompatibilitySettingsManagerImpl compatibilitySettingsManager =
                (CompatibilitySettingsManagerImpl) SCIMCommonComponentHolder.getCompatibilitySettingsManager();

        CompatibilitySetting disablePasswordUpdateInMeEndpointCompatibilitySetting = null;
        try {
            if (compatibilitySettingsManager != null) {
                disablePasswordUpdateInMeEndpointCompatibilitySetting =
                        compatibilitySettingsManager.getCompatibilitySettingsByGroupAndSetting(tenantDomain,
                                COMPATIBILITY_SETTING_GROUP_SCIM2,
                                COMPATIBILITY_SETTING_DISABLE_PASSWORD_UPDATE_IN_ME_ENDPOINT);
            }

            boolean isDisablePasswordUpdateInMeEndpoint = false;

            if (disablePasswordUpdateInMeEndpointCompatibilitySetting != null &&
                    disablePasswordUpdateInMeEndpointCompatibilitySetting.getCompatibilitySettings() != null &&
                    disablePasswordUpdateInMeEndpointCompatibilitySetting.getCompatibilitySettings()
                            .get(COMPATIBILITY_SETTING_GROUP_SCIM2) != null) {

                String settingValue = disablePasswordUpdateInMeEndpointCompatibilitySetting.getCompatibilitySettings()
                        .get(COMPATIBILITY_SETTING_GROUP_SCIM2)
                        .getSettingValue(COMPATIBILITY_SETTING_DISABLE_PASSWORD_UPDATE_IN_ME_ENDPOINT);
                isDisablePasswordUpdateInMeEndpoint = Boolean.parseBoolean(settingValue);
            }

            if (isDisablePasswordUpdateInMeEndpoint) {
                String errorMessage = "Password update is not allowed for scim2/Me endpoint";
                if (log.isDebugEnabled()) {
                    log.debug(errorMessage);
                }
                throw new BadRequestException(errorMessage, ResponseCodeConstants.INVALID_REQUEST);
            }
        } catch (CompatibilitySettingException e) {
            log.error(
                    "Error while retrieving compatibility setting for disablePasswordUpdateInMeEndpoint for tenant: " +
                            tenantDomain, e);
        }
    }

    /**
     * Validates the claims being updated against the restrictions applicable to the initiating persona.
     * Self-service (/scim2/Me) requests are validated against the end user attribute profile, while admin and
     * application initiated requests are validated against the console attribute profile.
     *
     * @param initiatingPersona  Initiating persona of the current flow.
     * @param claimsBeingUpdated Set of local claim URIs that are about to be updated.
     * @throws BadRequestException If one or more of the claims are restricted for the initiating persona.
     * @throws CharonException     If an error occurs while retrieving the local claims.
     */
    private void validateClaimsBeingUpdated(Flow.InitiatingPersona initiatingPersona, Set<String> claimsBeingUpdated)
            throws BadRequestException, CharonException {

        if (Flow.InitiatingPersona.USER.equals(initiatingPersona)) {
            SCIMCommonUtils.validateBlockedClaimsForMeEndpoint(claimsBeingUpdated);
        }
        String attributeProfileName = getAttributeProfileName(initiatingPersona);
        if (attributeProfileName != null && isReadOnlyAttributesEnforced()) {
            SCIMCommonUtils.validateReadOnlyClaimsForAttributeProfile(claimsBeingUpdated, attributeProfileName,
                    tenantDomain);
        }
    }

    /**
     * Removes the claims that are restricted for the initiating persona from the claims to be updated, so that their
     * existing values are kept. The restricted claims are the read-only claims, and the claims blocked for the
     * /scim2/Me endpoint.
     *
     * @param user                   {@link User} object.
     * @param initiatingPersona      Initiating persona of the current flow.
     * @param claimsBeingUpdated     Set of local claim URIs that are about to be updated.
     * @param userClaimsToBeAdded    User claims to be added.
     * @param userClaimsToBeModified User claims to be added or modified.
     * @param userClaimsToBeDeleted  User claims to be deleted.
     * @throws CharonException If an error occurs while retrieving the local claims.
     */
    private void removeRestrictedClaimsFromUpdate(User user, Flow.InitiatingPersona initiatingPersona,
                                                  Set<String> claimsBeingUpdated,
                                                  Map<String, String> userClaimsToBeAdded,
                                                  Map<String, String> userClaimsToBeModified,
                                                  Map<String, String> userClaimsToBeDeleted) throws CharonException {

        String attributeProfileName = getAttributeProfileName(initiatingPersona);
        if (attributeProfileName == null) {
            return;
        }

        Set<String> restrictedClaims = new TreeSet<>(SCIMCommonUtils.getReadOnlyClaimsForAttributeProfile(
                claimsBeingUpdated, attributeProfileName, tenantDomain));
        if (Flow.InitiatingPersona.USER.equals(initiatingPersona)) {
            restrictedClaims.addAll(SCIMCommonUtils.getBlockedClaimsForMeEndpoint(claimsBeingUpdated));
        }
        if (restrictedClaims.isEmpty()) {
            return;
        }

        if (log.isDebugEnabled()) {
            log.debug(String.format("Ignoring the updates to the restricted claims %s of user '%s'.",
                    restrictedClaims, user.getId()));
        }
        userClaimsToBeAdded.keySet().removeAll(restrictedClaims);
        userClaimsToBeModified.keySet().removeAll(restrictedClaims);
        userClaimsToBeDeleted.keySet().removeAll(restrictedClaims);
    }

    /**
     * Get the attribute profile whose read-only configurations apply to the initiating persona.
     *
     * @param initiatingPersona Initiating persona of the current flow.
     * @return Attribute profile name, or null if no attribute profile applies to the initiating persona.
     */
    private String getAttributeProfileName(Flow.InitiatingPersona initiatingPersona) {

        if (Flow.InitiatingPersona.USER.equals(initiatingPersona)) {
            return ClaimConstants.DefaultAllowedClaimProfile.END_USER.getProfileName();
        }
        if (Flow.InitiatingPersona.ADMIN.equals(initiatingPersona) ||
                Flow.InitiatingPersona.APPLICATION.equals(initiatingPersona)) {
            return ClaimConstants.DefaultAllowedClaimProfile.CONSOLE.getProfileName();
        }
        return null;
    }

    /**
     * Checks whether the read-only configurations of the attribute profiles should be enforced for SCIM2 user
     * updates, based on the tenant compatibility setting.
     *
     * @return True if the attribute profile read-only configurations should be enforced.
     */
    private boolean isReadOnlyAttributesEnforced() {

        CompatibilitySettingsService compatibilitySettingsService =
                SCIMCommonComponentHolder.getCompatibilitySettingsService();
        if (compatibilitySettingsService == null) {
            return false;
        }

        try {
            CompatibilitySettingGroup settingGroup =
                    compatibilitySettingsService.getCompatibilitySettingsByGroupAndSetting(tenantDomain,
                            COMPATIBILITY_SETTING_GROUP_SCIM2, COMPATIBILITY_SETTING_ENFORCE_READ_ONLY_ATTRIBUTES)
                            .getCompatibilitySetting(COMPATIBILITY_SETTING_GROUP_SCIM2);
            return settingGroup != null && Boolean.parseBoolean(
                    settingGroup.getSettingValue(COMPATIBILITY_SETTING_ENFORCE_READ_ONLY_ATTRIBUTES));
        } catch (CompatibilitySettingException e) {
            log.error("Error while retrieving compatibility setting for enforceReadOnlyAttributes for tenant: " +
                    tenantDomain, e);
        }
        return false;
    }
}
