/*
 * Copyright (c) 2017, WSO2 LLC. (https://www.wso2.org)
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.scim2.common.impl;

import org.apache.commons.lang.StringUtils;
import org.json.JSONArray;
import org.json.JSONObject;
import org.mockito.Mock;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.invocation.InvocationOnMock;
import org.mockito.stubbing.Answer;
import org.testng.Assert;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.CarbonConstants;
import org.wso2.carbon.base.CarbonBaseConstants;
import org.wso2.carbon.base.MultitenantConstants;
import org.wso2.carbon.context.OperationScopeValidationContext;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.context.model.OperationScopeSet;
import org.wso2.carbon.identity.compatibility.settings.core.CompatibilitySettingsManagerImpl;
import org.wso2.carbon.identity.compatibility.settings.core.exception.CompatibilitySettingException;
import org.wso2.carbon.identity.compatibility.settings.core.model.CompatibilitySetting;
import org.wso2.carbon.identity.compatibility.settings.core.model.CompatibilitySettingGroup;
import org.wso2.carbon.identity.compatibility.settings.core.service.CompatibilitySettingsService;
import org.wso2.carbon.identity.application.authentication.framework.util.FrameworkUtils;
import org.wso2.carbon.identity.application.common.IdentityApplicationManagementException;
import org.wso2.carbon.identity.application.common.model.InboundProvisioningConfig;
import org.wso2.carbon.identity.application.common.model.ServiceProvider;
import org.wso2.carbon.identity.application.mgt.ApplicationManagementService;
import org.wso2.carbon.identity.claim.metadata.mgt.ClaimMetadataHandler;
import org.wso2.carbon.identity.claim.metadata.mgt.ClaimMetadataManagementService;
import org.wso2.carbon.identity.claim.metadata.mgt.model.AttributeMapping;
import org.wso2.carbon.identity.claim.metadata.mgt.model.ExternalClaim;
import org.wso2.carbon.identity.claim.metadata.mgt.model.LocalClaim;
import org.wso2.carbon.identity.claim.metadata.mgt.util.ClaimConstants;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.configuration.mgt.core.ConfigurationManager;
import org.wso2.carbon.identity.core.context.IdentityContext;
import org.wso2.carbon.identity.core.context.model.Flow;
import org.wso2.carbon.identity.core.context.model.UserActor;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.event.services.IdentityEventService;
import org.wso2.carbon.identity.mgt.policy.PolicyViolationException;
import org.wso2.carbon.identity.organization.management.service.util.OrganizationManagementUtil;
import org.wso2.carbon.identity.role.v2.mgt.core.RoleManagementService;
import org.wso2.carbon.identity.role.v2.mgt.core.model.UserBasicInfo;
import org.wso2.carbon.identity.scim2.common.DAO.GroupDAO;
import org.wso2.carbon.identity.scim2.common.extenstion.SCIMUserStoreErrorResolver;
import org.wso2.carbon.identity.scim2.common.group.SCIMGroupHandler;
import org.wso2.carbon.identity.scim2.common.internal.action.PreUpdateProfileActionExecutor;
import org.wso2.carbon.identity.scim2.common.internal.component.SCIMCommonComponentHolder;
import org.wso2.carbon.identity.user.action.api.constant.UserActionError;
import org.wso2.carbon.identity.user.action.api.exception.UserActionExecutionClientException;
import org.wso2.carbon.user.core.UserStoreClientException;
import org.wso2.carbon.user.core.common.PaginatedUserResponse;
import org.wso2.charon3.core.config.SCIMConfigConstants;
import org.wso2.charon3.core.config.SCIMSystemSchemaExtensionBuilder;
import org.wso2.charon3.core.exceptions.ForbiddenException;
import org.wso2.charon3.core.exceptions.NotImplementedException;
import org.wso2.charon3.core.extensions.UserManager;
import org.wso2.charon3.core.objects.plainobjects.UsersGetResponse;
import org.wso2.charon3.core.objects.plainobjects.GroupsGetResponse;
import org.wso2.carbon.identity.scim2.common.test.utils.CommonTestUtils;
import org.wso2.carbon.identity.scim2.common.utils.AttributeMapper;
import org.wso2.carbon.identity.scim2.common.utils.SCIMCommonConstants;
import org.wso2.carbon.identity.scim2.common.utils.SCIMCommonUtils;
import org.wso2.carbon.identity.testutil.Whitebox;
import org.wso2.carbon.user.api.Claim;
import org.wso2.carbon.user.api.ClaimMapping;
import org.wso2.carbon.user.api.RealmConfiguration;
import org.wso2.carbon.user.core.UserCoreConstants;
import org.wso2.carbon.user.core.UserStoreException;
import org.wso2.carbon.user.core.UserStoreManager;
import org.wso2.carbon.user.core.claim.ClaimManager;
import org.wso2.carbon.user.core.common.AbstractUserStoreManager;
import org.wso2.carbon.user.core.jdbc.JDBCUserStoreManager;
import org.wso2.carbon.user.core.model.Condition;
import org.wso2.carbon.user.core.service.RealmService;
import org.wso2.carbon.user.core.util.UserCoreUtil;
import org.wso2.carbon.user.mgt.RolePermissionManagementService;
import org.wso2.charon3.core.attributes.Attribute;
import org.wso2.charon3.core.attributes.MultiValuedAttribute;
import org.wso2.charon3.core.config.SCIMUserSchemaExtensionBuilder;
import org.wso2.charon3.core.exceptions.AbstractCharonException;
import org.wso2.charon3.core.exceptions.BadRequestException;
import org.wso2.charon3.core.exceptions.CharonException;
import org.wso2.charon3.core.exceptions.ConflictException;
import org.wso2.charon3.core.exceptions.NotFoundException;
import org.wso2.charon3.core.objects.Group;
import org.wso2.charon3.core.objects.User;
import org.wso2.charon3.core.protocol.ResponseCodeConstants;
import org.wso2.charon3.core.schema.AttributeSchema;
import org.wso2.charon3.core.schema.SCIMAttributeSchema;
import org.wso2.charon3.core.schema.SCIMConstants;
import org.wso2.charon3.core.schema.SCIMDefinitions;
import org.wso2.charon3.core.schema.SCIMResourceSchemaManager;
import org.wso2.charon3.core.schema.SCIMResourceTypeSchema;
import org.wso2.charon3.core.utils.ResourceManagerUtil;
import org.wso2.charon3.core.utils.codeutils.ExpressionNode;
import org.wso2.charon3.core.utils.codeutils.PatchOperation;
import org.wso2.charon3.core.utils.codeutils.FilterTreeManager;
import org.wso2.charon3.core.utils.codeutils.Node;
import org.wso2.charon3.core.utils.codeutils.SearchRequest;
import org.wso2.carbon.identity.configuration.mgt.core.model.Resource;
import org.wso2.carbon.identity.unique.claim.mgt.constants.UniqueClaimConstants;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.file.Paths;
import java.security.PrivilegedActionException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import javax.servlet.http.HttpServletResponse;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.MockitoAnnotations.initMocks;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertThrows;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;
import static org.wso2.carbon.identity.workflow.mgt.util.WorkflowErrorConstants.ErrorMessages.ERROR_CODE_USER_WF_ALREADY_EXISTS;
import static org.wso2.carbon.identity.workflow.mgt.util.WorkflowErrorConstants.ErrorMessages.ERROR_CODE_USER_WF_USER_NOT_FOUND;
import static org.wso2.charon3.core.schema.SCIMConstants.CUSTOM_EXTENSION_SCHEMA_URI;
import static org.wso2.charon3.core.schema.SCIMConstants.ENTERPRISE_USER_SCHEMA_URI;

/*
 * Unit tests for SCIMUserManager
 */
@WithCarbonHome
public class SCIMUserManagerTest {

    private static final String USERNAME_LOCAL_CLAIM = "http://wso2.org/claims/username";
    private static final String USERID_LOCAL_CLAIM = "http://wso2.org/claims/userid";
    private static final String ROLES_LOCAL_CLAIM = "http://wso2.org/claims/roles";
    private static final String EMAIL_ADDRESS_LOCAL_CLAIM = "http://wso2.org/claims/emailaddress";
    private static final String LASTNAME_LOCAL_CLAIM = "http://wso2.org/claims/lastname";
    private static final String GIVEN_NAME_LOCAL_CLAIM = "http://wso2.org/claims/givenname";
    private static final String NICK_AME_LOCAL_CLAIM = "http://wso2.org/claims/nickname";
    private static final String GROUPS_LOCAL_CLAIM = "http://wso2.org/claims/groups";
    private static final String DISPLAY_NAME_LOCAL_CLAIM = "http://wso2.org/claims/displayName";
    private static final String ADDRESS_LOCALITY_LOCAL_CLAIM = "http://wso2.org/claims/addresses.locality";
    private static final String ADDRESS_REGION_LOCAL_CLAIM = "http://wso2.org/claims/region";
    private static final String ADDRESS_LOCAL_CLAIM = "http://wso2.org/claims/addresses";
    private static final String USER_SCHEMA_ADDRESS_HOME = "urn:ietf:params:scim:schemas:core:2.0:User:addresses.home";
    private static final String USER_SCHEMA_ADDRESS_WORK= "urn:ietf:params:scim:schemas:core:2.0:User:addresses.work";
    private static final String MAX_LIMIT_RESOURCE_NAME = "user-response-limit";
    private static final String SHARED_PROFILE_VALUE_RESOLVING_METHOD_PROPERTY = "sharedProfileValueResolvingMethod";
    private static final String ATTRIBUTE_PROFILES_PROPERTY = "profiles";
    private static final String SUPPORTED_BY_DEFAULT_PROPERTY = "supportedByDefault";

    private static final String TEST_PRE_PASSWORD_ACTION_FAILURE_MESSAGE = "Compromised password";
    private static final String TEST_PRE_PASSWORD_ACTION_FAILURE_DESCRIPTION =
            "The provided password is compromised. Provide something different.";
    private static final String DUPLICATE_CLAIM_ERROR_MESSAGE = "Duplicate Claim!";
    private static final String COMPATIBILITY_SETTING_GROUP_SCIM2 = "scim2";
    private static final String COMPATIBILITY_SETTING_DISABLE_PASSWORD_UPDATE_IN_ME_ENDPOINT =
            "disablePasswordUpdateInMeEndpoint";
    private static final String COMPATIBILITY_SETTING_ENFORCE_READ_ONLY_ATTRIBUTES =
            "enforceReadOnlyAttributes";

    @Mock
    private AbstractUserStoreManager mockedUserStoreManager;
    @Mock
    private JDBCUserStoreManager mockedJDBCUserStoreManager;

    @Mock
    private ClaimManager mockedClaimManager;

    @Mock
    private GroupDAO mockedGroupDAO;

    @Mock
    private SCIMAttributeSchema mockedSCIMAttributeSchema;

    @Mock
    private AttributeSchema mockedAttributeSchema;

    @Mock
    private RealmConfiguration mockedRealmConfig;

    @Mock
    private User mockedUser;

    @Mock
    private RealmConfiguration mockRealmConfig;

    @Mock
    private IdentityUtil mockIdentityUtil;

    @Mock
    private ClaimMetadataHandler mockClaimMetadataHandler;

    @Mock
    private RealmService mockRealmService;

    @Mock
    private AbstractUserStoreManager secondaryUserStoreManager;

    @Mock
    private JDBCUserStoreManager secondaryUserStoreManagerJDBC;

    @Mock
    private ClaimMetadataManagementService mockClaimMetadataManagementService;

    @Mock
    private ApplicationManagementService applicationManagementService;

    @Mock
    private SCIMGroupHandler mockedSCIMGroupHandler;

    @Mock
    private ConfigurationManager mockedConfigurationManager;

    @Mock
    private RoleManagementService mockedRoleManagementServiceV2;

    @Mock
    private RolePermissionManagementService mockedRolePermissionManagementService;
    private MockedStatic<SCIMUserSchemaExtensionBuilder> scimUserSchemaExtensionBuilder;
    private MockedStatic<SCIMSystemSchemaExtensionBuilder> scimSystemSchemaExtensionBuilder;
    private MockedStatic<IdentityUtil> identityUtil;
    private MockedStatic<SCIMCommonUtils> scimCommonUtils;
    private MockedStatic<AttributeMapper> attributeMapper;
    private MockedStatic<ClaimMetadataHandler> claimMetadataHandler;
    private MockedStatic<CarbonConstants> carbonConstants;
    private MockedStatic<IdentityTenantUtil> identityTenantUtil;
    private MockedStatic<ApplicationManagementService> applicationManagementServiceMockedStatic;
    private MockedStatic<SCIMCommonComponentHolder> scimCommonComponentHolder;
    private MockedStatic<ResourceManagerUtil> resourceManagerUtil;
    private MockedStatic<UserCoreUtil> userCoreUtil;
    private MockedStatic<OrganizationManagementUtil> organizationManagementUtil;

    @BeforeMethod
    public void setUpMethod() throws Exception {

        initPrivilegedCarbonContext();
        initMocks(this);
        mockUnpaginatedRoleListing(mockedUserStoreManager);
        identityUtil = mockStatic(IdentityUtil.class);
        scimCommonUtils = mockStatic(SCIMCommonUtils.class);
        carbonConstants = mockStatic(CarbonConstants.class);
        identityTenantUtil = mockStatic(IdentityTenantUtil.class);
        applicationManagementServiceMockedStatic = mockStatic(ApplicationManagementService.class);
        scimCommonComponentHolder = mockStatic(SCIMCommonComponentHolder.class);
        scimUserSchemaExtensionBuilder = mockStatic(SCIMUserSchemaExtensionBuilder.class);
        scimSystemSchemaExtensionBuilder = mockStatic(SCIMSystemSchemaExtensionBuilder.class);
        claimMetadataHandler = mockStatic(ClaimMetadataHandler.class);
        resourceManagerUtil = mockStatic(ResourceManagerUtil.class);
        organizationManagementUtil = mockStatic(OrganizationManagementUtil.class);
        organizationManagementUtil.when(() -> OrganizationManagementUtil.isOrganization(anyString()))
                .thenReturn(false);
        SCIMUserSchemaExtensionBuilder mockSCIMUserSchemaExtensionBuilder = mock(SCIMUserSchemaExtensionBuilder.class);
        SCIMSystemSchemaExtensionBuilder mockSCIMSystemSchemaExtensionBuilder = mock(SCIMSystemSchemaExtensionBuilder.class);
        scimUserSchemaExtensionBuilder.when(SCIMUserSchemaExtensionBuilder::getInstance).thenReturn(mockSCIMUserSchemaExtensionBuilder);
        when(mockSCIMUserSchemaExtensionBuilder.getExtensionSchema()).thenReturn(mockedSCIMAttributeSchema);
        when(mockedSCIMAttributeSchema.getURI()).thenReturn(ENTERPRISE_USER_SCHEMA_URI)
                .thenReturn(CUSTOM_EXTENSION_SCHEMA_URI);
        scimSystemSchemaExtensionBuilder.when(SCIMSystemSchemaExtensionBuilder::getInstance).thenReturn(mockSCIMSystemSchemaExtensionBuilder);
        when(mockSCIMSystemSchemaExtensionBuilder.getExtensionSchema()).thenReturn(mockedSCIMAttributeSchema);
        scimCommonComponentHolder.when(SCIMCommonComponentHolder::getClaimManagementService)
                .thenReturn(mockClaimMetadataManagementService);
        scimCommonComponentHolder.when(SCIMCommonComponentHolder::getRoleManagementServiceV2)
                .thenReturn(mockedRoleManagementServiceV2);
        scimCommonUtils.when(SCIMCommonUtils::isGroupBasedUserFilteringImprovementsEnabled).thenReturn(true);
    }

    @AfterMethod
    public void tearDown() {
        identityUtil.close();
        scimCommonUtils.close();
        carbonConstants.close();
        identityTenantUtil.close();
        applicationManagementServiceMockedStatic.close();
        scimCommonComponentHolder.close();
        scimUserSchemaExtensionBuilder.close();
        scimSystemSchemaExtensionBuilder.close();
        claimMetadataHandler.close();
        resourceManagerUtil.close();
        organizationManagementUtil.close();
    }

    @DataProvider(name = "ClaimData")
    public Object[][] data() {

        String coreClaimUri1;
        String testMappedAttributesCore1;

        String coreClaimUri2;
        String testMappedAttributesCore2;

        String userClaimUri1;
        String testMappedAttributesUser1;

        String userClaimUri2;
        String testMappedAttributesUser2;

        Claim claim1 = new Claim();
        Claim claim2 = new Claim();
        Claim claim3 = new Claim();
        Claim claim4 = new Claim();

        coreClaimUri1 = "testCoreClaimURI1";
        claim1.setClaimUri(coreClaimUri1);
        testMappedAttributesCore1 = "MappedAttributesCore1";

        coreClaimUri2 = "testCoreClaimURI2";
        claim2.setClaimUri(coreClaimUri2);
        testMappedAttributesCore2 = "MappedAttributesCore2";

        userClaimUri1 = "testUserClaimURI1";
        claim3.setClaimUri(userClaimUri1);
        testMappedAttributesUser1 = "MappedAttributesUser1";

        userClaimUri2 = "testUserClaimURI2";
        claim4.setClaimUri(userClaimUri2);
        testMappedAttributesUser2 = "MappedAttributesUser2";

        ClaimMapping cMap1 = new ClaimMapping(claim1, testMappedAttributesCore1);
        ClaimMapping cMap2 = new ClaimMapping(claim2, testMappedAttributesCore2);
        ClaimMapping cMap3 = new ClaimMapping(claim3, testMappedAttributesUser1);
        ClaimMapping cMap4 = new ClaimMapping(claim4, testMappedAttributesUser2);

        ClaimMapping[] coreClaims = new ClaimMapping[]{cMap1, cMap2, cMap3, cMap4};

        HashMap<String, Boolean> requiredAttributes = new HashMap<String, Boolean>() {
            {
                put("test1.test", true);
            }
        };

        String[] roles = new String[]{"role1", "role2", "role3"};

        return new Object[][]{
                {coreClaims, requiredAttributes, roles}
        };
    }

    @Test(dataProvider = "ClaimData")
    public void testGetMe(Object[] cMap, HashMap<String, Boolean> required, String[] userRoles) throws Exception {

        when(mockedClaimManager.getAllClaimMappings(anyString())).thenReturn((ClaimMapping[]) cMap);

        SCIMUserSchemaExtensionBuilder sb = spy(new SCIMUserSchemaExtensionBuilder());
        scimUserSchemaExtensionBuilder.when(SCIMUserSchemaExtensionBuilder::getInstance).thenReturn(sb);
        when(sb.getExtensionSchema()).thenReturn(mockedSCIMAttributeSchema);

        identityUtil.when(() -> IdentityUtil.extractDomainFromName(anyString())).thenReturn("testPrimaryDomain");

        scimCommonUtils.when(() -> SCIMCommonUtils.convertLocalToSCIMDialect(anyMap(), anyMap())).thenReturn(new HashMap<String, String>() {{
            put(SCIMConstants.CommonSchemaConstants.ID_URI, "1f70378a-69bb-49cf-aa51-a0493c09110c");
        }});

        Field userStoreManagerHolderField = AbstractUserStoreManager.class.getDeclaredField("userStoreManagerHolder");
        userStoreManagerHolderField.setAccessible(true);
        userStoreManagerHolderField.set(mockedUserStoreManager, new HashMap<String, UserStoreManager>());

        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString())).thenReturn(secondaryUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getRoleListOfUser(anyString())).thenReturn(userRoles);
        attributeMapper = mockStatic(AttributeMapper.class);
        attributeMapper.when(() -> AttributeMapper.constructSCIMObjectFromAttributes(any(), anyMap(), anyInt())).thenReturn(mockedUser);
        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockedRealmConfig);
        when(mockedRealmConfig.getEveryOneRoleName()).thenReturn("roleName");
        when(mockedUserStoreManager.getTenantId()).thenReturn(1234567);
        org.wso2.carbon.user.core.common.User user = new org.wso2.carbon.user.core.common.User();
        user.setUsername("testUserName");
        user.setUserID(UUID.randomUUID().toString());
        when(mockedUserStoreManager.getUser(anyString(), nullable(String.class))).thenReturn(user);
        CommonTestUtils.initPrivilegedCarbonContext(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        claimMetadataHandler.when(ClaimMetadataHandler::getInstance).thenReturn(mockClaimMetadataHandler);
        when(mockClaimMetadataHandler.getMappingsFromOtherDialectToCarbon(anyString(), anySet(), anyString()))
                .thenReturn(new HashSet<ExternalClaim>());

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        assertNotNull(scimUserManager.getMe("testUserName", required));
        attributeMapper.close();
    }

    @Test(dataProvider = "groupName")
    public void testGetGroup(String groupId, String roleName, String userStoreDomain, Object expected)
            throws Exception {

        when(mockedGroupDAO.getGroupNameById(anyInt(), anyString())).thenReturn(roleName);
        identityUtil.when(() -> IdentityUtil.extractDomainFromName(anyString())).thenReturn(userStoreDomain);
        when(mockedUserStoreManager.getGroup(groupId, null)).
                thenReturn(buildUserCoreGroupResponse(roleName, groupId, userStoreDomain));
        scimCommonUtils.when(() -> SCIMCommonUtils.getSCIMGroupURL()).thenReturn("https://localhost:9443/scim2/Groups");

        CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME = true;

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        Group result = scimUserManager.getGroup(groupId, new HashMap<>());
        String actual = null;
        if (result != null) {
            actual = result.getDisplayName();
        }
        assertEquals(actual, expected);
    }

    @DataProvider(name = "groupName")
    public Object[][] groupName() throws Exception {

        Group group = new Group();
        group.setDisplayName("roleName");
        return new Object[][]{
                {"123456", null, "userStoreDomain", null},
                {"567890", "roleName", null, "roleName"}
        };
    }

    @Test
    public void testPatchGroupMembershipOnlyDoesNotUpdateGroupName() throws Exception {

        // A membership-only PATCH (no displayName change) must not trigger a redundant group rename.
        String groupId = "group-id-1";
        String groupName = "Internal/engineering";
        String memberName = "Internal/john";
        String memberId = "member-id-1";

        identityUtil.when(() -> IdentityUtil.extractDomainFromName(anyString())).thenReturn("Internal");
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString())).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.getUserIDFromProperties(anyString(), anyString(), anyString()))
                .thenReturn(memberId);

        Map<String, String> memberObject = new HashMap<>();
        memberObject.put(SCIMConstants.GroupSchemaConstants.DISPLAY, memberName);
        memberObject.put(SCIMConstants.GroupSchemaConstants.VALUE, memberId);
        PatchOperation memberOperation = new PatchOperation();
        memberOperation.setOperation(SCIMConstants.OperationalConstants.ADD);
        memberOperation.setAttributeName(SCIMConstants.GroupSchemaConstants.MEMBERS);
        memberOperation.setValues(memberObject);

        Map<String, List<PatchOperation>> patchOperations = new HashMap<>();
        patchOperations.put(SCIMConstants.GroupSchemaConstants.MEMBERS,
                Collections.singletonList(memberOperation));

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        scimUserManager.patchGroup(groupId, groupName, patchOperations);

        verify(mockedUserStoreManager).updateUserListOfRoleWithID(eq(groupName), any(), any());
        verify(mockedUserStoreManager, never()).updateGroupName(any(), any());
    }

    @Test
    public void testPatchGroupRenameUpdatesGroupName() throws Exception {

        // A genuine rename PATCH (displayName changes) must still trigger the group rename exactly once.
        String groupId = "group-id-2";
        String currentGroupName = "Internal/engineering";
        String newGroupName = "Internal/platform";

        identityUtil.when(() -> IdentityUtil.extractDomainFromName(anyString())).thenReturn("Internal");
        scimCommonUtils.when(() -> SCIMCommonUtils.getGroupNameWithDomain(currentGroupName))
                .thenReturn(currentGroupName);
        scimCommonUtils.when(() -> SCIMCommonUtils.getGroupNameWithDomain(newGroupName))
                .thenReturn(newGroupName);
        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(null);

        PatchOperation displayNameOperation = new PatchOperation();
        displayNameOperation.setOperation(SCIMConstants.OperationalConstants.REPLACE);
        displayNameOperation.setAttributeName(SCIMConstants.GroupSchemaConstants.DISPLAY_NAME);
        displayNameOperation.setValues(newGroupName);

        Map<String, List<PatchOperation>> patchOperations = new HashMap<>();
        patchOperations.put(SCIMConstants.GroupSchemaConstants.DISPLAY_NAME,
                Collections.singletonList(displayNameOperation));

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        scimUserManager.patchGroup(groupId, currentGroupName, patchOperations);

        verify(mockedUserStoreManager, times(1)).updateGroupName(currentGroupName, newGroupName);
    }

    @Test(dataProvider = "getGroupException")
    public void testGetGroupWithExceptions(String roleName, String userStoreDomain) throws Exception {

        Field field = AbstractUserStoreManager.class.getDeclaredField("userStoreManagerHolder");
        field.setAccessible(true);
        field.set(mockedUserStoreManager, new HashMap<String, UserStoreManager>());

        when(mockedGroupDAO.getGroupNameById(anyInt(), anyString())).thenReturn(roleName);
        identityUtil.when(() -> IdentityUtil.extractDomainFromName(anyString())).thenReturn(userStoreDomain);

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        try {
            scimUserManager.getGroup("1234567", new HashMap<>());
        } catch (CharonException e) {
            assertEquals(e.getDetail(), "Error in retrieving the group");
        }
    }

    @DataProvider(name = "getGroupException")
    public Object[][] getGroupException() {

        return new Object[][]{
                {"testRole", "testDomainName"}
        };
    }

    @DataProvider(name = "groupNameWithFilters")
    public Object[][] groupNameWithFilters() throws Exception {

        return new Object[][]{
                {"filter " + SCIMConstants.CommonSchemaConstants.CREATED_URI + " eq 2018/12/01",
                        "testRole", "testDomainName"},
                {"filter " + SCIMConstants.GroupSchemaConstants.DISPLAY_URI + " eq testUser",
                        "testRole", "testDomainName"}
        };
    }

    @DataProvider(name = "groupWithPagination")
    public Object[][] groupWithPagination() throws Exception {

        return new Object[][]{
                // start Index = 1, count = 2, results = 2, total = 6
                {1, 2, 2, 6},
                // start Index = 2, count = not specified, results = 5, total = 6
                {2, null, 5, 6},
                // start Index = not specified, count = not specified, results = 6, total = 6
                {null, null, 6, 6},
                // start Index = 7, count = 1, results = 0, total = 6
                {7, 1, 0, 6},
                // start Index = Maximum Value, count = 2, results = 0, total = 6
                {Integer.MAX_VALUE, 2, 0, 6},
                // start Index = 3, count = Maximum Value, results = 5, total = 6
                {3, Integer.MAX_VALUE, 4, 6}

        };
    }

    @Test(dataProvider = "groupNameWithFilters")
    public void testListGroupsWithFilter(String filter, String roleName, String userStoreDomain) throws Exception {

        ExpressionNode node = new ExpressionNode(filter);
        List<String> list = new ArrayList<>();
        list.add(roleName);

        List<org.wso2.carbon.user.core.common.User> users = new ArrayList<>();
        org.wso2.carbon.user.core.common.User user = new org.wso2.carbon.user.core.common.User();
        user.setUserID(UUID.randomUUID().toString());
        user.setUserStoreDomain(userStoreDomain);
        user.setUsername("testUser");
        users.add(user);

        Map<String, Boolean> requiredAttributes = null;
        Map<String, String> attributes = new HashMap<String, String>() {{
            put(SCIMConstants.CommonSchemaConstants.ID_URI, "1");
        }};
        when(mockedGroupDAO.getGroupNameList(anyString(), anyString(), anyInt(), anyString()))
                .thenReturn(list.toArray(new String[0]));
        when(mockedGroupDAO.isExistingGroup("testRole", 0)).thenReturn(true);
        when(mockedGroupDAO.getSCIMGroupAttributes(0, "testRole")).thenReturn(attributes);
        identityUtil.when(() -> IdentityUtil.extractDomainFromName(anyString())).thenReturn(userStoreDomain);

        Field field = AbstractUserStoreManager.class.getDeclaredField("userStoreManagerHolder");
        field.setAccessible(true);
        field.set(mockedUserStoreManager, new HashMap<String, UserStoreManager>());

        when(mockedUserStoreManager.isExistingRole(anyString(), anyBoolean())).thenReturn(true);
        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockRealmConfig);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString())).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getUserListWithID(anyString(), anyString(), anyString())).thenReturn(users);
        when(mockedUserStoreManager.getRoleListOfUserWithID(anyString())).thenReturn(list);
        org.wso2.carbon.user.core.common.Group[] groupsArray = {buildUserCoreGroupResponse(roleName, "1234",
                "dummyDomain")};
        when(mockedUserStoreManager.listGroups(any(Condition.class), anyString(), anyInt(),
                anyInt(), nullable(String.class), nullable(String.class))).thenReturn(Arrays.asList(groupsArray.clone()));
        when(mockedUserStoreManager.getGroupByGroupName(roleName, null)).
                thenReturn(buildUserCoreGroupResponse(roleName, "123456789", null));
        when(mockRealmConfig.getAdminRoleName()).thenReturn("admin");
        when(mockRealmConfig.isPrimary()).thenReturn(false);
        when(mockRealmConfig.getUserStoreProperty(anyString())).thenReturn("value");
        when(mockRealmConfig.getEveryOneRoleName()).thenReturn("admin");

        when(mockIdentityUtil.extractDomainFromName(anyString())).thenReturn("value");

        CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME = true;

        Map<String, String> scimToLocalClaimsMap = new HashMap<>();
        scimToLocalClaimsMap.put("urn:ietf:params:scim:schemas:core:2.0:User:userName",
                "http://wso2.org/claims/username");
        scimCommonUtils.when(() -> SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimsMap);

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        GroupsGetResponse groupsResponse = scimUserManager.listGroupsWithGET(node, 1, 1, null, null,
                null, requiredAttributes);

        assertEquals(groupsResponse.getGroups().size(), 1);
    }

    @Test(dataProvider = "groupWithPagination")
    public void testFilterGroupsWithPagination(Integer startIndex, Integer count, Integer results, Integer totalResult)
            throws Exception {

        org.wso2.carbon.user.core.common.Group[] groupsArray = {
                buildUserCoreGroupResponse("group1", "1", "dummyDomain"),
                buildUserCoreGroupResponse("group2", "2", "dummyDomain"),
                buildUserCoreGroupResponse("group3", "3", "dummyDomain"),
                buildUserCoreGroupResponse("group4", "4", "dummyDomain"),
                buildUserCoreGroupResponse("group5", "5", "dummyDomain"),
                buildUserCoreGroupResponse("group6", "6", "dummyDomain")
        };
        String[] groups = new String[]{"group1", "group2", "group3", "group4", "group5", "group6"};
        Node node = new ExpressionNode("filter urn:ietf:params:scim:schemas:core:2.0:Group:displayName co group");

        when(mockedUserStoreManager.getRoleNames(anyString(), anyInt(), eq(false), eq(true), eq(true))).thenReturn(groups);
        when(mockedUserStoreManager.isExistingRole(anyString(), anyBoolean())).thenReturn(true);
        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockRealmConfig);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(any())).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);
        List<org.wso2.carbon.user.core.common.User> users = new ArrayList<>();
        users.add(mock(org.wso2.carbon.user.core.common.User.class));
        when(mockedUserStoreManager.getUserListWithID(anyString(), anyString(), anyString())).thenReturn(users);
        when(mockedUserStoreManager.getRoleListOfUserWithID(anyString())).thenReturn(Arrays.asList(groups.clone()));
        CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME = true;
        userCoreUtil = mockStatic(UserCoreUtil.class);
        userCoreUtil.when(() -> UserCoreUtil.isEveryoneRole(anyString(), eq(mockedRealmConfig))).thenReturn(false);

        for (org.wso2.carbon.user.core.common.Group group : groupsArray) {
            when(mockedUserStoreManager.getGroupByGroupName(group.getGroupName(), null)).thenReturn(
                    buildUserCoreGroupResponse(group.getGroupName(), group.getGroupID(), group.getUserStoreDomain()));
        }

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        GroupsGetResponse groupsResponse = scimUserManager.listGroupsWithGET(node, startIndex, count,
                null, null, "PRIMARY", null);

        assertEquals(groupsResponse.getGroups().size(), results);
        assertEquals(groupsResponse.getTotalGroups(), totalResult);
        userCoreUtil.close();
    }

    @Test(dataProvider = "groupWithPagination")
    public void testListGroupsWithPagination(Integer startIndex, Integer count, Integer results, Integer totalResult)
            throws Exception {

        String[] groups = new String[]{"group1", "group2", "group3", "group4", "group5", "group6"};
        when(mockedUserStoreManager.isRoleAndGroupSeparationEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getRoleNames(anyString(), anyInt(), anyBoolean(), anyBoolean(), anyBoolean()))
                .thenReturn(groups);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString())).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockedRealmConfig);

        when(mockIdentityUtil.extractDomainFromName(anyString())).thenReturn("PRIMARY");
        for (String group : groups) {
            when(mockedUserStoreManager.getGroupByGroupName(group, null)).
                    thenReturn(buildUserCoreGroupResponse(group, "123456789", null));
        }
        CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME = true;

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        GroupsGetResponse groupsResponse = scimUserManager.listGroupsWithGET(null, startIndex, count,
                null, null, "PRIMARY", null);

        assertEquals(groupsResponse.getGroups().size(), results);
        assertEquals(groupsResponse.getTotalGroups(), totalResult);
    }

    @DataProvider(name = "paginatedGroupListing")
    public Object[][] paginatedGroupListing() {

        return new Object[][]{
                // startIndex, count, MaxRoleNameListLength, limit asked of the store (one more than the page while the
                // page is below the cap), offset, page size, store total, total, counted.
                {101, 50, "100", 51, 101, 50, 151, 151, true},
                {1, null, "100", 100, 1, 100, 151, 151, true},
                {1, 200, "100", 100, 1, 100, 151, 151, true},
                {1, null, null, UserCoreConstants.MAX_USER_ROLE_LIST, 1, 6, 6, 6, false},
                {1, 10, "100", 11, 1, 6, 6, 6, false},
                {141, 20, "100", 21, 141, 11, 151, 151, true}
        };
    }

    @Test(dataProvider = "paginatedGroupListing")
    public void testListGroupsWithPaginatedUserStore(Integer startIndex, Integer count, String maxRoleNameListLength,
                                                     int expectedLimit, int expectedOffset, int pageSize,
                                                     int storeTotal, int expectedTotal, boolean countQueried)
            throws Exception {

        String[] page = new String[pageSize];
        for (int i = 0; i < pageSize; i++) {
            page[i] = "group" + (expectedOffset + i);
            when(mockedUserStoreManager.getGroupByGroupName(page[i], null))
                    .thenReturn(buildUserCoreGroupResponse(page[i], "id-" + page[i], null));
        }
        when(mockedUserStoreManager.isRoleAndGroupSeparationEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString())).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockedRealmConfig);
        when(mockedRealmConfig.getUserStoreProperty(UserCoreConstants.RealmConfig.PROPERTY_MAX_ROLE_LIST))
                .thenReturn(maxRoleNameListLength);
        doReturn(page).when(mockedUserStoreManager).listRoleNames("PRIMARY/*", expectedLimit, expectedOffset);
        when(mockedUserStoreManager.countRoleNames("PRIMARY/*")).thenReturn((long) storeTotal);
        when(mockIdentityUtil.extractDomainFromName(anyString())).thenReturn("PRIMARY");
        CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME = true;

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        GroupsGetResponse groupsResponse = scimUserManager.listGroupsWithGET(null, startIndex, count,
                null, null, "PRIMARY", null);

        assertEquals(groupsResponse.getGroups().size(), pageSize);
        assertEquals(groupsResponse.getTotalGroups(), expectedTotal);
        assertEquals(groupsResponse.getGroups().get(0).getDisplayName(), page[0]);
        verify(mockedUserStoreManager).listRoleNames("PRIMARY/*", expectedLimit, expectedOffset);
        verify(mockedUserStoreManager, times(countQueried ? 1 : 0)).countRoleNames(anyString());
        verify(mockedUserStoreManager, never()).getRoleNames(anyString(), anyInt(), anyBoolean(), anyBoolean(),
                anyBoolean());
    }

    @Test
    public void testListGroupsResolvesTotalWhenUserStoreCannotCount() throws Exception {

        String[] groups = new String[]{"group1", "group2", "group3"};
        when(mockedUserStoreManager.isRoleAndGroupSeparationEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getRoleNames(anyString(), anyInt(), anyBoolean(), anyBoolean(), anyBoolean()))
                .thenReturn(groups);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString())).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockedRealmConfig);
        // One group more than the page is asked for; the page is full, so the unpaginated listing gives the total.
        doReturn(groups).when(mockedUserStoreManager).listRoleNames("PRIMARY/*", 3, 1);
        when(mockedUserStoreManager.countRoleNames(anyString()))
                .thenThrow(new org.wso2.carbon.user.core.NotImplementedException("Not implemented."));
        when(mockIdentityUtil.extractDomainFromName(anyString())).thenReturn("PRIMARY");
        for (String group : groups) {
            when(mockedUserStoreManager.getGroupByGroupName(group, null))
                    .thenReturn(buildUserCoreGroupResponse(group, "id-" + group, null));
        }
        CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME = true;

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        GroupsGetResponse groupsResponse = scimUserManager.listGroupsWithGET(null, 1, 2,
                null, null, "PRIMARY", null);

        assertEquals(groupsResponse.getGroups().size(), 2);
        assertEquals(groupsResponse.getTotalGroups(), 3);
        verify(mockedUserStoreManager).listRoleNames("PRIMARY/*", 3, 1);
        verify(mockedUserStoreManager).countRoleNames("PRIMARY/*");
        verify(mockedUserStoreManager).getRoleNames(anyString(), anyInt(), anyBoolean(), anyBoolean(), anyBoolean());
    }

    @DataProvider(name = "uncountedGroupListing")
    public Object[][] uncountedGroupListing() {

        return new Object[][]{
                // startIndex, count, names the store returns for count + 1, rows, total, unpaginated listing read.
                {301, 51, 43, 43, 343, false},
                {1, 50, 51, 50, 100, true},
                {1000, 51, 0, 0, 100, true}
        };
    }

    @Test(dataProvider = "uncountedGroupListing")
    public void testListGroupsWhenUserStoreCannotCount(int startIndex, int count, int returned, int rows, int total,
                                                      boolean unpaginatedListed) throws Exception {

        // The unpaginated listing is capped at MaxRoleNameListLength, as the LDAP user stores cap it.
        String[] capped = new String[100];
        for (int i = 0; i < capped.length; i++) {
            capped[i] = "group" + (i + 1);
        }
        String[] page = new String[returned];
        for (int i = 0; i < returned; i++) {
            page[i] = "group" + (startIndex + i);
            when(mockedUserStoreManager.getGroupByGroupName(page[i], null))
                    .thenReturn(buildUserCoreGroupResponse(page[i], "id-" + page[i], null));
        }
        when(mockedUserStoreManager.isRoleAndGroupSeparationEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getRoleNames(anyString(), anyInt(), anyBoolean(), anyBoolean(), anyBoolean()))
                .thenReturn(capped);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString())).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockedRealmConfig);
        doReturn(page).when(mockedUserStoreManager).listRoleNames("PRIMARY/*", count + 1, startIndex);
        when(mockedUserStoreManager.countRoleNames(anyString()))
                .thenThrow(new org.wso2.carbon.user.core.NotImplementedException("Not implemented."));
        when(mockIdentityUtil.extractDomainFromName(anyString())).thenReturn("PRIMARY");
        CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME = true;

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        GroupsGetResponse groupsResponse = scimUserManager.listGroupsWithGET(null, startIndex, count,
                null, null, "PRIMARY", null);

        assertEquals(groupsResponse.getGroups().size(), rows);
        assertEquals(groupsResponse.getTotalGroups(), total);
        verify(mockedUserStoreManager).listRoleNames("PRIMARY/*", count + 1, startIndex);
        verify(mockedUserStoreManager).countRoleNames("PRIMARY/*");
        verify(mockedUserStoreManager, times(unpaginatedListed ? 1 : 0)).getRoleNames(anyString(), anyInt(),
                anyBoolean(), anyBoolean(), anyBoolean());
    }

    @DataProvider(name = "uncountedGroupListingWithoutUnpaginatedListing")
    public Object[][] uncountedGroupListingWithoutUnpaginatedListing() {

        return new Object[][]{
                // startIndex, count, names the store returns for count + 1, rows, total (null: the listing fails).
                {1, 50, 51, 50, 51},
                {1000, 51, 0, 0, null}
        };
    }

    @Test(dataProvider = "uncountedGroupListingWithoutUnpaginatedListing")
    public void testListGroupsWhenUserStoreCannotCountAndUnpaginatedListingFails(int startIndex, int count,
                                                                                int returned, int rows, Integer total)
            throws Exception {

        String[] page = new String[returned];
        for (int i = 0; i < returned; i++) {
            page[i] = "group" + (startIndex + i);
            when(mockedUserStoreManager.getGroupByGroupName(page[i], null))
                    .thenReturn(buildUserCoreGroupResponse(page[i], "id-" + page[i], null));
        }
        when(mockedUserStoreManager.isRoleAndGroupSeparationEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getRoleNames(anyString(), anyInt(), anyBoolean(), anyBoolean(), anyBoolean()))
                .thenThrow(new org.wso2.carbon.user.core.UserStoreException("The directory is not reachable."));
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString())).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockedRealmConfig);
        doReturn(page).when(mockedUserStoreManager).listRoleNames("PRIMARY/*", count + 1, startIndex);
        when(mockedUserStoreManager.countRoleNames(anyString()))
                .thenThrow(new org.wso2.carbon.user.core.NotImplementedException("Not implemented."));
        when(mockIdentityUtil.extractDomainFromName(anyString())).thenReturn("PRIMARY");
        CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME = true;

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        if (total == null) {
            // An empty page past the end has nothing in hand, so the failed listing fails the request.
            assertThrows(CharonException.class, () -> scimUserManager.listGroupsWithGET(null, startIndex, count,
                    null, null, "PRIMARY", null));
            return;
        }
        GroupsGetResponse groupsResponse = scimUserManager.listGroupsWithGET(null, startIndex, count,
                null, null, "PRIMARY", null);

        // The page in hand is served with its lower bound.
        assertEquals(groupsResponse.getGroups().size(), rows);
        assertEquals(groupsResponse.getTotalGroups(), (int) total);
    }

    @Test
    public void testListGroupsFallsBackWhenUserStoreDeclinesPaging() throws Exception {

        // setUpMethod makes listRoleNames throw NotImplementedException, as a store with custom role SQL does.
        String[] groups = new String[]{"group1", "group2", "group3"};
        when(mockedUserStoreManager.isRoleAndGroupSeparationEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getRoleNames(anyString(), anyInt(), anyBoolean(), anyBoolean(), anyBoolean()))
                .thenReturn(groups);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString())).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockedRealmConfig);
        when(mockIdentityUtil.extractDomainFromName(anyString())).thenReturn("PRIMARY");
        for (String group : groups) {
            when(mockedUserStoreManager.getGroupByGroupName(group, null))
                    .thenReturn(buildUserCoreGroupResponse(group, "id-" + group, null));
        }
        CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME = true;

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        GroupsGetResponse groupsResponse = scimUserManager.listGroupsWithGET(null, 2, 5,
                null, null, "PRIMARY", null);

        assertEquals(groupsResponse.getGroups().size(), 2);
        assertEquals(groupsResponse.getTotalGroups(), 3);
        verify(mockedUserStoreManager).listRoleNames("PRIMARY/*", 6, 2);
        verify(mockedUserStoreManager, never()).countRoleNames(anyString());
        verify(mockedUserStoreManager).getRoleNames(anyString(), anyInt(), anyBoolean(), anyBoolean(), anyBoolean());
    }

    @DataProvider(name = "paginatedGroupFilters")
    public Object[][] paginatedGroupFilters() {

        return new Object[][]{
                {"filter " + SCIMConstants.GroupSchemaConstants.DISPLAY_NAME_URI + " eq grp", "PRIMARY/grp"},
                {"filter " + SCIMConstants.GroupSchemaConstants.DISPLAY_NAME_URI + " sw grp", "PRIMARY/grp*"},
                {"filter " + SCIMConstants.GroupSchemaConstants.DISPLAY_NAME_URI + " ew grp", "PRIMARY/*grp"},
                {"filter " + SCIMConstants.GroupSchemaConstants.DISPLAY_NAME_URI + " co grp", "PRIMARY/*grp*"},
                {"filter " + SCIMConstants.GroupSchemaConstants.DISPLAY_NAME_URI + " co g_p", null},
                {"filter " + SCIMConstants.GroupSchemaConstants.DISPLAY_NAME_URI + " co g%p", null},
                {"filter " + SCIMConstants.GroupSchemaConstants.DISPLAY_NAME_URI + " co g*p", null}
        };
    }

    @Test(dataProvider = "paginatedGroupFilters")
    public void testFilterGroupsWithPaginatedUserStore(String filter, String expectedPagedFilter) throws Exception {

        String[] groups = new String[]{"grp1", "grp2", "grp3"};
        Node node = new ExpressionNode(filter);
        when(mockedUserStoreManager.getRoleNames(anyString(), anyInt(), anyBoolean(), anyBoolean(), anyBoolean()))
                .thenReturn(groups);
        if (expectedPagedFilter != null) {
            doReturn(new String[]{"grp2", "grp3"}).when(mockedUserStoreManager)
                    .listRoleNames(expectedPagedFilter, 3, 2);
            when(mockedUserStoreManager.countRoleNames(expectedPagedFilter)).thenReturn(3L);
        }
        when(mockedUserStoreManager.isExistingRole(anyString(), anyBoolean())).thenReturn(true);
        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockRealmConfig);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(any())).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);
        for (String group : groups) {
            when(mockedUserStoreManager.getGroupByGroupName(group, null))
                    .thenReturn(buildUserCoreGroupResponse(group, "id-" + group, "PRIMARY"));
        }
        CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME = true;
        userCoreUtil = mockStatic(UserCoreUtil.class);
        try {
            userCoreUtil.when(() -> UserCoreUtil.isEveryoneRole(anyString(), any())).thenReturn(false);

            SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
            GroupsGetResponse groupsResponse = scimUserManager.listGroupsWithGET(node, 2, 2,
                    null, null, "PRIMARY", null);

            assertEquals(groupsResponse.getGroups().size(), 2);
            assertEquals(groupsResponse.getTotalGroups(), 3);
            if (expectedPagedFilter != null) {
                verify(mockedUserStoreManager, never()).getRoleNames(anyString(), anyInt(), anyBoolean(),
                        anyBoolean(), anyBoolean());
            } else {
                verify(mockedUserStoreManager, never()).listRoleNames(anyString(), anyInt(), anyInt());
            }
        } finally {
            userCoreUtil.close();
        }
    }

    @Test
    public void testFilterGroupsResolvesTotalWhenUserStoreCannotCount() throws Exception {

        String[] groups = new String[]{"grp1", "grp2", "grp3"};
        Node node = new ExpressionNode("filter " + SCIMConstants.GroupSchemaConstants.DISPLAY_NAME_URI + " sw grp");
        when(mockedUserStoreManager.getRoleNames(anyString(), anyInt(), anyBoolean(), anyBoolean(), anyBoolean()))
                .thenReturn(groups);
        // One group more than the page is asked for; the page is full, so the unpaginated listing gives the total.
        doReturn(groups).when(mockedUserStoreManager).listRoleNames("PRIMARY/grp*", 3, 1);
        when(mockedUserStoreManager.countRoleNames("PRIMARY/grp*"))
                .thenThrow(new org.wso2.carbon.user.core.NotImplementedException("Not implemented."));
        when(mockedUserStoreManager.isExistingRole(anyString(), anyBoolean())).thenReturn(true);
        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockRealmConfig);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(any())).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);
        for (String group : groups) {
            when(mockedUserStoreManager.getGroupByGroupName(group, null))
                    .thenReturn(buildUserCoreGroupResponse(group, "id-" + group, "PRIMARY"));
        }
        CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME = true;
        userCoreUtil = mockStatic(UserCoreUtil.class);
        try {
            userCoreUtil.when(() -> UserCoreUtil.isEveryoneRole(anyString(), any())).thenReturn(false);

            SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
            GroupsGetResponse groupsResponse = scimUserManager.listGroupsWithGET(node, 1, 2,
                    null, null, "PRIMARY", null);

            assertEquals(groupsResponse.getGroups().size(), 2);
            assertEquals(groupsResponse.getTotalGroups(), 3);
            verify(mockedUserStoreManager).countRoleNames("PRIMARY/grp*");
            verify(mockedUserStoreManager).getRoleNames(anyString(), anyInt(), anyBoolean(), anyBoolean(),
                    anyBoolean());
        } finally {
            userCoreUtil.close();
        }
    }

    @Test(dataProvider = "listUser")
    public void testListUsersWithGET(List<org.wso2.carbon.user.core.common.User> users,
                                     boolean isScimEnabledForPrimary, boolean isScimEnabledForSecondary,
                                     int expectedResultCount) throws Exception {

        Map<String, String> scimToLocalClaimMap = new HashMap<>();
        scimToLocalClaimMap.put("urn:ietf:params:scim:schemas:core:2.0:User:userName",
                "http://wso2.org/claims/username");
        scimToLocalClaimMap.put("urn:ietf:params:scim:schemas:core:2.0:id", "http://wso2.org/claims/userid");

        scimCommonUtils.when(() -> SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimMap);
        scimCommonUtils.when(() -> SCIMCommonUtils.convertLocalToSCIMDialect(anyMap(), anyMap())).thenReturn(new HashMap<String, String>() {{
            put(SCIMConstants.CommonSchemaConstants.ID_URI, "1f70378a-69bb-49cf-aa51-a0493c09110c");
        }});

        when(mockedUserStoreManager.getUserListWithID("http://wso2.org/claims/userid", "*", null)).thenReturn(users);
        when(mockedUserStoreManager.getRoleListOfUserWithID(anyString())).thenReturn(new ArrayList<>());
        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockedRealmConfig);
        when(mockedRealmConfig.getUserStoreProperty(UserCoreConstants.RealmConfig.PROPERTY_DOMAIN_NAME))
                .thenReturn("PRIMARY");
        when(mockedUserStoreManager.getSecondaryUserStoreManager("PRIMARY")).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(isScimEnabledForPrimary);
        when(mockedUserStoreManager.getSecondaryUserStoreManager("SECONDARY")).thenReturn(secondaryUserStoreManager);
        when(secondaryUserStoreManager.isSCIMEnabled()).thenReturn(isScimEnabledForSecondary);

        identityTenantUtil.when(() -> IdentityTenantUtil.getRealmService()).thenReturn(mockRealmService);
        when(mockRealmService.getBootstrapRealmConfiguration()).thenReturn(mockedRealmConfig);

        HashMap<String, Boolean> requiredClaimsMap = new HashMap<>();
        requiredClaimsMap.put("urn:ietf:params:scim:schemas:core:2.0:User:userName", false);
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        UsersGetResponse result = scimUserManager.listUsersWithGET(null, 1, 0, null, null, requiredClaimsMap);
        assertEquals(result.getUsers().size(), expectedResultCount);
    }

    @DataProvider(name = "listUser")
    public Object[][] listUser() throws Exception {

        List<org.wso2.carbon.user.core.common.User> users = new ArrayList<>();

        org.wso2.carbon.user.core.common.User user1 = new org.wso2.carbon.user.core.common.User();
        user1.setUserID(UUID.randomUUID().toString());
        user1.setUsername("testUser1");
        user1.setUserStoreDomain("PRIMARY");

        org.wso2.carbon.user.core.common.User user2 = new org.wso2.carbon.user.core.common.User();
        user2.setUserID(UUID.randomUUID().toString());
        user2.setUsername("testUser2");
        user2.setUserStoreDomain("PRIMARY");

        org.wso2.carbon.user.core.common.User user3 = new org.wso2.carbon.user.core.common.User();
        user3.setUserID(UUID.randomUUID().toString());
        user3.setUsername("testUser3");
        user3.setUserStoreDomain("SECONDARY");

        users.add(user1);
        users.add(user2);
        users.add(user3);

        return new Object[][]{

                // If SCIM is enabled for both primary and secondary, result should contain a total of 4 entries,
                // including the metadata in index position.
                {users, true, true, 3},

                // If SCIM is enabled for primary but not for secondary, result should contain 3 entries including
                // the metadata in index position and 2 users [testUser1, testUser2] from primary user-store domain.
                {users, true, false, 2},

                // If SCIM is enabled for secondary but not for primary, result should contain 2 entries including
                // the metadata in index position and 1 users [SECONDARY/testUser3] from secondary user-store domain.
                {users, false, true, 1},

                // If no users are present in user-stores, result should contain a single entry for metadata.
                {Collections.EMPTY_LIST, true, true, 0}
        };
    }

    @Test(dataProvider = "userInfoForFiltering")
    public void testFilteringUsersWithGET(List<org.wso2.carbon.user.core.common.User> users, String filter,
                                          int expectedResultCount, List<org.wso2.carbon.user.core.common.User>
                                                  filteredUsers) throws Exception {

        Map<String, String> scimToLocalClaimMap = new HashMap<>();
        scimToLocalClaimMap.put("urn:ietf:params:scim:schemas:core:2.0:User:userName",
                "http://wso2.org/claims/username");
        scimToLocalClaimMap.put("urn:ietf:params:scim:schemas:core:2.0:id", "http://wso2.org/claims/userid");
        scimToLocalClaimMap.put("urn:ietf:params:scim:schemas:core:2.0:User:emails",
                "http://wso2.org/claims/emailaddress");
        scimToLocalClaimMap.put("urn:ietf:params:scim:schemas:core:2.0:User:name.givenName",
                "http://wso2.org/claims/givenname");

        scimCommonUtils.when(() -> SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimMap);
        scimCommonUtils.when(() -> SCIMCommonUtils.convertLocalToSCIMDialect(anyMap(), anyMap())).thenReturn(new HashMap<String, String>() {{
            put(SCIMConstants.CommonSchemaConstants.ID_URI, "1f70378a-69bb-49cf-aa51-a0493c09110c");
        }});

        when(mockedUserStoreManager.getUserListWithID("http://wso2.org/claims/userid", "*", null)).thenReturn(users);
        when(mockedUserStoreManager.getUserListWithID("http://wso2.org/claims/givenname", "testUser", "default"))
                .thenReturn(filteredUsers);
        when(mockedUserStoreManager.getUserListWithID(any(Condition.class), anyString(), anyString(), anyInt(),
                anyInt(), nullable(String.class), nullable(String.class))).thenReturn(filteredUsers);
        when(mockedUserStoreManager.getPaginatedUserListWithID(any(Condition.class), anyString(), anyString(), anyInt(),
                anyInt(), nullable(String.class), nullable(String.class)))
                .thenReturn(new PaginatedUserResponse(filteredUsers));
        when(mockedUserStoreManager.getRoleListOfUserWithID(anyString())).thenReturn(new ArrayList<>());
        when(mockedUserStoreManager.getSecondaryUserStoreManager("PRIMARY")).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);

        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockedRealmConfig);
        when(mockedRealmConfig.getUserStoreProperty(UserCoreConstants.RealmConfig.PROPERTY_MAX_USER_LIST))
                .thenReturn("100");

        identityTenantUtil.when(IdentityTenantUtil::getRealmService).thenReturn(mockRealmService);
        when(mockRealmService.getBootstrapRealmConfiguration()).thenReturn(mockedRealmConfig);
        identityUtil.when(IdentityUtil::isGroupsVsRolesSeparationImprovementsEnabled).thenReturn(false);

        ClaimMapping[] claimMappings = getTestClaimMappings();
        when(mockedClaimManager.getAllClaimMappings(anyString())).thenReturn(claimMappings);

        String claimDialectUri = SCIMCommonConstants.SCIM_USER_CLAIM_DIALECT;

        AttributeMapping givenNameAttributePrimary = new AttributeMapping("PRIMARY", "http://wso2.org/claims/givenname");
        AttributeMapping givenNameAttributeSecondary = new AttributeMapping("SECONDARY", "http://wso2.org/claims/givenname");
        List<AttributeMapping> givenNameAttributeList = new ArrayList<>();
        givenNameAttributeList.add(givenNameAttributePrimary);
        givenNameAttributeList.add(givenNameAttributeSecondary);

        AttributeMapping emailAttributePrimary = new AttributeMapping("PRIMARY", "http://wso2.org/claims/emailaddress");
        AttributeMapping emailAttributeSecondary = new AttributeMapping("SECONDARY", "http://wso2.org/claims/emailaddress");
        List<AttributeMapping> emailAttributeList = new ArrayList<>();
        emailAttributeList.add(emailAttributePrimary);
        emailAttributeList.add(emailAttributeSecondary);

        Map<String, String> supportedByDefaultProperties = new HashMap<String, String>() {{
            put("SupportedByDefault", "true");
            put("ReadOnly", "true");
        }};

        List<LocalClaim> localClaimList = new ArrayList<LocalClaim>() {{
            add(new LocalClaim(GIVEN_NAME_LOCAL_CLAIM, givenNameAttributeList, supportedByDefaultProperties));
            add(new LocalClaim(EMAIL_ADDRESS_LOCAL_CLAIM, emailAttributeList, supportedByDefaultProperties));
        }};

        List<ExternalClaim> externalClaimList = new ArrayList<ExternalClaim>() {{
            add(new ExternalClaim(claimDialectUri, claimDialectUri + ":name.givenName", GIVEN_NAME_LOCAL_CLAIM));
            add(new ExternalClaim(claimDialectUri, claimDialectUri + ":emails", EMAIL_ADDRESS_LOCAL_CLAIM));
        }};

        when(mockClaimMetadataManagementService.getLocalClaims(anyString())).thenReturn(localClaimList);
        when(mockClaimMetadataManagementService.getExternalClaims(anyString(), anyString()))
                .thenReturn(externalClaimList);

        HashMap<String, Boolean> requiredClaimsMap = new HashMap<>();
        requiredClaimsMap.put("urn:ietf:params:scim:schemas:core:2.0:User:userName", false);

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, "carbon.super");

        Node node = null;
        if (StringUtils.isNotBlank(filter)) {
            SCIMResourceTypeSchema schema = SCIMResourceSchemaManager.getInstance().getUserResourceSchema();
            FilterTreeManager filterTreeManager = new FilterTreeManager(filter, schema);
            node = filterTreeManager.buildTree();
        }

        UsersGetResponse result = scimUserManager.listUsersWithGET(node, 1, null, null, null, null,
                requiredClaimsMap);
        assertEquals(result.getUsers().size(), expectedResultCount);
    }

    @Test
    public void testPaginatedFilteringWithIdentityAndNonIdentityClaims() throws Exception {

        org.wso2.carbon.user.core.common.User testUser1 = new org.wso2.carbon.user.core.common.User(UUID.randomUUID()
                .toString(), "testUser1", "testUser1");
        testUser1.setUserStoreDomain("PRIMARY");
        List<org.wso2.carbon.user.core.common.User> filteredUsers = new ArrayList<>();
        filteredUsers.add(testUser1);

        Map<String, String> scimToLocalClaimMap = new HashMap<>();
        scimToLocalClaimMap.put("urn:ietf:params:scim:schemas:core:2.0:User:userName",
                "http://wso2.org/claims/username");
        scimToLocalClaimMap.put("urn:ietf:params:scim:schemas:core:2.0:id", "http://wso2.org/claims/userid");
        scimCommonUtils.when(() -> SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimMap);
        scimCommonUtils.when(() -> SCIMCommonUtils.convertLocalToSCIMDialect(anyMap(), anyMap()))
                .thenReturn(new HashMap<String, String>() {{
                    put(SCIMConstants.CommonSchemaConstants.ID_URI, "1f70378a-69bb-49cf-aa51-a0493c09110c");
                }});

        int count = 10;
        when(mockedUserStoreManager.getPaginatedUserListWithID(any(Condition.class), anyString(), anyString(),
                eq(count), anyInt(), nullable(String.class), nullable(String.class)))
                .thenReturn(new PaginatedUserResponse(filteredUsers));
        when(mockedUserStoreManager.getRoleListOfUserWithID(anyString())).thenReturn(new ArrayList<>());
        when(mockedUserStoreManager.getSecondaryUserStoreManager("PRIMARY")).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockedRealmConfig);
        when(mockedRealmConfig.getUserStoreProperty(UserCoreConstants.RealmConfig.PROPERTY_MAX_USER_LIST))
                .thenReturn("100");
        identityTenantUtil.when(IdentityTenantUtil::getRealmService).thenReturn(mockRealmService);
        when(mockRealmService.getBootstrapRealmConfiguration()).thenReturn(mockedRealmConfig);
        identityUtil.when(IdentityUtil::isGroupsVsRolesSeparationImprovementsEnabled).thenReturn(false);
        when(mockedClaimManager.getAllClaimMappings(anyString())).thenReturn(getTestClaimMappings());

        // name.givenName maps to a user store claim and emails maps to an identity claim.
        String identityLocalClaim = "http://wso2.org/claims/identity/accountDisabled";
        Map<String, String> claimProperties = new HashMap<String, String>() {{
            put("SupportedByDefault", "true");
            put("ReadOnly", "true");
        }};
        List<LocalClaim> localClaimList = new ArrayList<LocalClaim>() {{
            add(new LocalClaim(GIVEN_NAME_LOCAL_CLAIM, Collections.singletonList(
                    new AttributeMapping("PRIMARY", "givenName")), claimProperties));
            add(new LocalClaim(identityLocalClaim, Collections.singletonList(
                    new AttributeMapping("PRIMARY", "accountDisabled")), claimProperties));
        }};
        String claimDialectUri = SCIMCommonConstants.SCIM_USER_CLAIM_DIALECT;
        List<ExternalClaim> externalClaimList = new ArrayList<ExternalClaim>() {{
            add(new ExternalClaim(claimDialectUri, claimDialectUri + ":name.givenName", GIVEN_NAME_LOCAL_CLAIM));
            add(new ExternalClaim(claimDialectUri, claimDialectUri + ":emails", identityLocalClaim));
        }};
        when(mockClaimMetadataManagementService.getLocalClaims(anyString())).thenReturn(localClaimList);
        when(mockClaimMetadataManagementService.getExternalClaims(anyString(), anyString()))
                .thenReturn(externalClaimList);

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, "carbon.super");
        SCIMResourceTypeSchema schema = SCIMResourceSchemaManager.getInstance().getUserResourceSchema();
        Node node = new FilterTreeManager("name.givenName eq testUser1 and emails eq false", schema).buildTree();

        HashMap<String, Boolean> requiredClaimsMap = new HashMap<>();
        requiredClaimsMap.put("urn:ietf:params:scim:schemas:core:2.0:User:userName", false);

        // Paginated request (count given, no domain) with both claim types must not be rejected.
        UsersGetResponse result = scimUserManager.listUsersWithGET(node, 1, count, null, null, null,
                requiredClaimsMap);
        assertEquals(result.getUsers().size(), filteredUsers.size());
    }

    @Test
    public void testFilteringUsersOfGroupWithGET() throws org.wso2.carbon.user.api.UserStoreException,
            IOException, BadRequestException, NotImplementedException, CharonException {

        String domain = "PRIMARY";
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        SCIMResourceTypeSchema schema = SCIMResourceSchemaManager.getInstance().getUserResourceSchema();
        FilterTreeManager filterTreeManager = new FilterTreeManager("groups eq admin", schema);
        Node node = filterTreeManager.buildTree();

        org.wso2.carbon.user.core.common.User testUser1 = new org.wso2.carbon.user.core.common.User(UUID.randomUUID()
                .toString(), "testUser1", "testUser1");
        testUser1.setUserStoreDomain("PRIMARY");
        List<org.wso2.carbon.user.core.common.User> filteredUsers = new ArrayList<>();
        filteredUsers.add(testUser1);

        scimCommonUtils.when(() -> SCIMCommonUtils.convertLocalToSCIMDialect(anyMap(), anyMap())).thenReturn(new HashMap<String, String>() {{
            put(SCIMConstants.CommonSchemaConstants.ID_URI, "1f70378a-69bb-49cf-aa51-a0493c09110c");
        }});

        when(mockedUserStoreManager.getSecondaryUserStoreManager(domain)).thenReturn(mockedJDBCUserStoreManager);
        when(mockedJDBCUserStoreManager.isSCIMEnabled()).thenReturn(true);

        when(mockedUserStoreManager.getRoleNames(anyString(), anyInt(), anyBoolean(), anyBoolean(), anyBoolean()))
                .thenReturn(new String[]{"admin"});

        ClaimMapping[] claimMappings = getTestClaimMappings();
        when(mockedClaimManager.getAllClaimMappings(anyString())).thenReturn(claimMappings);
        when(mockedUserStoreManager.getUserListWithID(any(), anyString(), anyString(), anyInt(), anyInt(), nullable(String.class), nullable(String.class))).thenReturn(filteredUsers);

        UsersGetResponse result = scimUserManager.listUsersWithGET(node, 1, filteredUsers.size(), null, null, domain, new HashMap<>());
        assertEquals(result.getUsers().size(), filteredUsers.size());
    }

    @Test
    public void testFilteringUsersOfRolesWithGET() throws Exception {

        String domain = "PRIMARY";
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        SCIMResourceTypeSchema schema = SCIMResourceSchemaManager.getInstance().getUserResourceSchema();
        FilterTreeManager filterTreeManager = new FilterTreeManager("roles.name eq admin", schema);
        Node node = filterTreeManager.buildTree();

        scimCommonUtils.when(() -> SCIMCommonUtils.convertLocalToSCIMDialect(anyMap(), anyMap()))
                .thenReturn(new HashMap<String, String>() {{
            put(SCIMConstants.CommonSchemaConstants.ID_URI, "1f70378a-69bb-49cf-aa51-a0493c09110c");
        }});

        when(mockedUserStoreManager.getSecondaryUserStoreManager(domain)).thenReturn(mockedJDBCUserStoreManager);
        when(mockedJDBCUserStoreManager.isSCIMEnabled()).thenReturn(true);

        UserBasicInfo userBasicInfo = new UserBasicInfo("testUser1", "zf70378a-69bb-59cf-aa51-a0493c09110k");
        List<UserBasicInfo> userBasicInfoList = new ArrayList<>();
        userBasicInfoList.add(userBasicInfo);

        when(mockedRoleManagementServiceV2.getUserListOfRoles(anyString(), anyInt(), anyInt(), nullable(String.class), nullable(String.class), anyString(), anyString()))
                .thenReturn(userBasicInfoList);
        // The total must come from the count API, not from the size of the returned page.
        when(mockedRoleManagementServiceV2.getUserCountOfRoles(anyString(), anyString(), anyString()))
                .thenReturn(150);

        CommonTestUtils.initPrivilegedCarbonContext();

        UsersGetResponse result = scimUserManager.listUsersWithGET(node, 1, 10, null, null, domain, new HashMap<>());
        assertEquals(result.getUsers().size(), userBasicInfoList.size());
        assertEquals(result.getTotalUsers(), 150);
    }

    @Test(expectedExceptions = BadRequestException.class)
    public void testFilteringUsersWithInvalidDomain() throws IOException, BadRequestException, NotImplementedException,
            CharonException {

        String domain = "INVALID_DOMAIN";
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(domain)).thenReturn(null);

        SCIMResourceTypeSchema schema = SCIMResourceSchemaManager.getInstance().getUserResourceSchema();
        FilterTreeManager filterTreeManager = new FilterTreeManager("groups eq admin", schema);
        Node node = filterTreeManager.buildTree();

        scimUserManager.listUsersWithGET(node, 1, 1, null, null, "domain", new HashMap<>());
    }

    @Test(expectedExceptions = BadRequestException.class)
    public void testFilteringUsersWithInvalidFilter() throws IOException, BadRequestException, NotImplementedException,
            CharonException {

        String domain = "INVALID_DOMAIN";
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(domain)).thenReturn(null);

        SCIMResourceTypeSchema schema = SCIMResourceSchemaManager.getInstance().getUserResourceSchema();
        FilterTreeManager filterTreeManager = new FilterTreeManager("groups gt admin", schema);
        Node node = filterTreeManager.buildTree();

        scimUserManager.listUsersWithGET(node, 1, 1, null, null, "domain", new HashMap<>());
    }

    @DataProvider(name = "userInfoForFiltering")
    public Object[][] userInfoForFiltering() {

        List<org.wso2.carbon.user.core.common.User> users = new ArrayList<org.wso2.carbon.user.core.common.User>();

        org.wso2.carbon.user.core.common.User testUser1 = new org.wso2.carbon.user.core.common.User(UUID.randomUUID()
                .toString(), "testUser1", "testUser1");
        Map<String, String> testUser1Attributes = new HashMap<>();
        testUser1Attributes.put("http://wso2.org/claims/givenname", "testUser");
        testUser1Attributes.put("http://wso2.org/claims/emailaddress", "testUser1@wso2.com");
        testUser1.setAttributes(testUser1Attributes);
        testUser1.setUserStoreDomain("PRIMARY");
        users.add(testUser1);

        org.wso2.carbon.user.core.common.User testUser2 = new org.wso2.carbon.user.core.common.User(UUID.randomUUID()
                .toString(), "testUser2", "testUser2");
        Map<String, String> testUser2Attributes = new HashMap<>();
        testUser2Attributes.put("http://wso2.org/claims/givenname", "testUser");
        testUser2Attributes.put("http://wso2.org/claims/emailaddress", "testUser2@wso2.com");
        testUser2.setAttributes(testUser2Attributes);
        testUser2.setUserStoreDomain("PRIMARY");
        users.add(testUser2);

        org.wso2.carbon.user.core.common.User testUser3 = new org.wso2.carbon.user.core.common.User(UUID.randomUUID()
                .toString(), "testUser3", "testUser3");
        Map<String, String> testUser3Attributes = new HashMap<>();
        testUser3Attributes.put("http://wso2.org/claims/givenname", "testNewUser");
        testUser3Attributes.put("http://wso2.org/claims/emailaddress", "testUser3@wso2.com");
        testUser3.setAttributes(testUser3Attributes);
        testUser3.setUserStoreDomain("PRIMARY");
        users.add(testUser3);

        return new Object[][]{

                {users, "name.givenName eq testUser", 2,
                        new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser1);
                            add(testUser2);
                        }}},
                {users, "name.givenName eq testUser and emails eq testUser1@wso2.com", 1,
                        new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser1);
                        }}},
                {users, "name.givenName ne testUser", 1,
                        new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser3);
                        }}},
                {users, "userName ne testUser1", 2,
                        new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2);
                            add(testUser3);
                        }}},
                {users, "name.givenName ne testNewUser and emails ne testUser1@wso2.com", 1,
                        new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2);
                        }}},
                // 'testUser1' is assumed to be part of the admin group.
                {users, "groups ne admin", 2,
                        new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3);
                        }}}
        };
    }

    @Test(dataProvider = "getDataForFilterUsersWithPagination")
    public void testFilteringUsersWithGETWithPagination(List<org.wso2.carbon.user.core.common.User> users, String filter,
                                                        PaginatedUserResponse filteredUsersWithPagination,
                                                        PaginatedUserResponse filteredUsersWithoutPagination,
                                                        boolean isConsiderTotalRecordsForTotalResultOfLDAPEnabled,
                                                        boolean isConsiderMaxLimitForTotalResultEnabled,
                                                        String domain, int count, int configuredMaxLimit, int expectedResultCount,
                                                        int expectedTotalCount) throws Exception {

        Map<String, String> scimToLocalClaimMap = new HashMap<>();
        scimToLocalClaimMap.put("urn:ietf:params:scim:schemas:core:2.0:User:userName",
                "http://wso2.org/claims/username");
        scimToLocalClaimMap.put("urn:ietf:params:scim:schemas:core:2.0:id", "http://wso2.org/claims/userid");
        scimToLocalClaimMap.put("urn:ietf:params:scim:schemas:core:2.0:User:emails",
                "http://wso2.org/claims/emailaddress");
        scimToLocalClaimMap.put("urn:ietf:params:scim:schemas:core:2.0:User:name.givenName",
                "http://wso2.org/claims/givenname");

        scimCommonUtils.when(() -> SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimMap);
        scimCommonUtils.when(() -> SCIMCommonUtils.convertLocalToSCIMDialect(anyMap(), anyMap())).thenReturn(new HashMap<String, String>() {{
            put(SCIMConstants.CommonSchemaConstants.ID_URI, "1f70378a-69bb-49cf-aa51-a0493c09110c");
        }});

        when(mockedUserStoreManager.getUserListWithID(any(Condition.class), anyString(), anyString(), eq(count),
                anyInt(), nullable(String.class), nullable(String.class)))
                .thenReturn(filteredUsersWithPagination.getFilteredUsers());

        when(mockedUserStoreManager.getUserListWithID(any(Condition.class), anyString(), anyString(),
                eq(configuredMaxLimit), anyInt(), nullable(String.class), nullable(String.class)))
                .thenReturn(filteredUsersWithoutPagination.getFilteredUsers());

        when(mockedUserStoreManager.getUserListWithID(any(Condition.class), anyString(), anyString(),
                eq(Integer.MAX_VALUE), anyInt(), nullable(String.class), nullable(String.class)))
                .thenReturn(filteredUsersWithoutPagination.getFilteredUsers());

        when(mockedUserStoreManager.getPaginatedUserListWithID(any(Condition.class), anyString(), anyString(), eq(count),
                anyInt(), nullable(String.class), nullable(String.class))).thenReturn(filteredUsersWithPagination);

        when(mockedUserStoreManager.getPaginatedUserListWithID(any(Condition.class), anyString(), anyString(), eq(configuredMaxLimit),
                anyInt(), nullable(String.class), nullable(String.class))).thenReturn(filteredUsersWithoutPagination);

        when(mockedUserStoreManager.getPaginatedUserListWithID(any(Condition.class), anyString(), anyString(), eq(Integer.MAX_VALUE),
                anyInt(), nullable(String.class), nullable(String.class))).thenReturn(filteredUsersWithoutPagination);

        when(mockedUserStoreManager.getUsersCount(any(Condition.class), anyString(), anyString(), eq(count),
                anyInt(), anyBoolean())).thenReturn(filteredUsersWithPagination.getFilteredUsers().size());

        when(mockedUserStoreManager.getUsersCount(any(Condition.class), anyString(), anyString(), eq(configuredMaxLimit),
                anyInt(), anyBoolean())).thenReturn(filteredUsersWithoutPagination.getFilteredUsers().size());

        when(mockedUserStoreManager.getUsersCount(any(Condition.class), anyString(), anyString(), eq(Integer.MAX_VALUE),
                anyInt(), anyBoolean())).thenReturn(filteredUsersWithoutPagination.getFilteredUsers().size());

        when(mockedUserStoreManager.getRoleListOfUserWithID(anyString())).thenReturn(new ArrayList<>());

        if(domain.equals("PRIMARY")){
            when(mockedUserStoreManager.getSecondaryUserStoreManager(null)).thenReturn(mockedUserStoreManager);
        } else {
            when(mockedUserStoreManager.getSecondaryUserStoreManager(null)).thenReturn(secondaryUserStoreManager);
        }

        when(mockedUserStoreManager.getSecondaryUserStoreManager("PRIMARY")).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);
        when(mockedUserStoreManager.getSecondaryUserStoreManager("SECONDARY")).thenReturn(secondaryUserStoreManagerJDBC);
        when(secondaryUserStoreManager.isSCIMEnabled()).thenReturn(true);

        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockedRealmConfig);
        when(secondaryUserStoreManager.getRealmConfiguration()).thenReturn(mockedRealmConfig);
        when(secondaryUserStoreManagerJDBC.getRealmConfiguration()).thenReturn(mockedRealmConfig);

        when(mockedRealmConfig.getUserStoreProperty(UserCoreConstants.RealmConfig.PROPERTY_MAX_USER_LIST))
                .thenReturn(Integer.toString(configuredMaxLimit));


        when(secondaryUserStoreManagerJDBC.countUsersWithClaims(anyString(), anyString())).thenReturn(
                Long.valueOf(users.size()));

        identityTenantUtil.when(() -> IdentityTenantUtil.getRealmService()).thenReturn(mockRealmService);
        when(mockRealmService.getBootstrapRealmConfiguration()).thenReturn(mockedRealmConfig);

        ClaimMapping[] claimMappings = getTestClaimMappings();
        when(mockedClaimManager.getAllClaimMappings(anyString())).thenReturn(claimMappings);

        HashMap<String, Boolean> requiredClaimsMap = new HashMap<>();
        requiredClaimsMap.put("urn:ietf:params:scim:schemas:core:2.0:User:userName", false);
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockClaimMetadataManagementService,
                MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);

        Node node = null;
        if (StringUtils.isNotBlank(filter)) {
            SCIMResourceTypeSchema schema = SCIMResourceSchemaManager.getInstance().getUserResourceSchema();
            FilterTreeManager filterTreeManager = new FilterTreeManager(filter, schema);
            node = filterTreeManager.buildTree();
        }

        scimCommonUtils.when(() -> SCIMCommonUtils.isConsiderTotalRecordsForTotalResultOfLDAPEnabled())
                .thenReturn(isConsiderTotalRecordsForTotalResultOfLDAPEnabled);
        scimCommonUtils.when(() -> SCIMCommonUtils.isConsiderMaxLimitForTotalResultEnabled())
                .thenReturn(isConsiderMaxLimitForTotalResultEnabled);

        Map<String, String> supportedByDefaultProperties = new HashMap<String, String>() {{
            put("SupportedByDefault", "true");
            put("ReadOnly", "true");
        }};

        String claimDialectUri = SCIMCommonConstants.SCIM_USER_CLAIM_DIALECT;
        AttributeMapping usernameAttributePrimary = new AttributeMapping("PRIMARY", "http://wso2.org/claims/username");
        AttributeMapping usernameAttributeSecondary = new AttributeMapping("SECONDARY", "http://wso2.org/claims/username");
        List<AttributeMapping> usernameAttributeList = new ArrayList<>();
        usernameAttributeList.add(usernameAttributePrimary);
        usernameAttributeList.add(usernameAttributeSecondary);

        AttributeMapping givenNameAttributePrimary = new AttributeMapping("PRIMARY", "http://wso2.org/claims/givenname");
        AttributeMapping givenNameAttributeSecondary = new AttributeMapping("SECONDARY", "http://wso2.org/claims/givenname");
        List<AttributeMapping> givenNameAttributeList = new ArrayList<>();
        givenNameAttributeList.add(givenNameAttributePrimary);
        givenNameAttributeList.add(givenNameAttributeSecondary);

        AttributeMapping emailAttributePrimary = new AttributeMapping("PRIMARY", "http://wso2.org/claims/emailaddress");
        AttributeMapping emailAttributeSecondary = new AttributeMapping("SECONDARY", "http://wso2.org/claims/emailaddress");
        List<AttributeMapping> emailAttributeList = new ArrayList<>();
        emailAttributeList.add(emailAttributePrimary);
        emailAttributeList.add(emailAttributeSecondary);
        List<LocalClaim> localClaimList = new ArrayList<LocalClaim>() {{
            add(new LocalClaim(USERNAME_LOCAL_CLAIM, usernameAttributeList, null));
            add(new LocalClaim(GIVEN_NAME_LOCAL_CLAIM, givenNameAttributeList, supportedByDefaultProperties));
            add(new LocalClaim(EMAIL_ADDRESS_LOCAL_CLAIM, emailAttributeList, supportedByDefaultProperties));
        }};

        List<ExternalClaim> externalClaimList = new ArrayList<ExternalClaim>() {{
            add(new ExternalClaim(claimDialectUri, claimDialectUri + ":userName", USERNAME_LOCAL_CLAIM));
            add(new ExternalClaim(claimDialectUri, claimDialectUri + ":name.givenName", GIVEN_NAME_LOCAL_CLAIM));
            add(new ExternalClaim(claimDialectUri, claimDialectUri + ":emails", EMAIL_ADDRESS_LOCAL_CLAIM));
        }};

        when(mockClaimMetadataManagementService.getLocalClaims(anyString())).thenReturn(localClaimList);
        when(mockClaimMetadataManagementService.getExternalClaims(anyString(), anyString())).thenReturn(externalClaimList);
        CommonTestUtils.initPrivilegedCarbonContext();
        UsersGetResponse userResponse = scimUserManager.listUsersWithGET(node, 1, count, null, null, domain,
                requiredClaimsMap);

        assertEquals(expectedResultCount, userResponse.getUsers().size());
        assertEquals(expectedTotalCount, userResponse.getTotalUsers());
    }

    @DataProvider(name = "getDataForFilterUsersWithPagination")
    public Object[][] getDataForFilterUsersWithPagination() {

        List<org.wso2.carbon.user.core.common.User> users = new ArrayList<org.wso2.carbon.user.core.common.User>();
        org.wso2.carbon.user.core.common.User testUser1 = new org.wso2.carbon.user.core.common.User(UUID.randomUUID()
                .toString(), "testUser1", "testUser1");
        Map<String, String> testUser1Attributes = new HashMap<>();
        testUser1Attributes.put("http://wso2.org/claims/givenname", "testUser");
        testUser1Attributes.put("http://wso2.org/claims/emailaddress", "testUser1@wso2.com");
        testUser1.setAttributes(testUser1Attributes);
        users.add(testUser1);

        org.wso2.carbon.user.core.common.User testUser2 = new org.wso2.carbon.user.core.common.User(UUID.randomUUID()
                .toString(), "testUser2", "testUser2");
        Map<String, String> testUser2Attributes = new HashMap<>();
        testUser2Attributes.put("http://wso2.org/claims/givenname", "testUser");
        testUser2Attributes.put("http://wso2.org/claims/emailaddress", "testUser2@wso2.com");
        testUser2.setAttributes(testUser2Attributes);
        users.add(testUser2);

        org.wso2.carbon.user.core.common.User testUser3 = new org.wso2.carbon.user.core.common.User(UUID.randomUUID()
                .toString(), "testUser3", "testUser3");
        Map<String, String> testUser3Attributes = new HashMap<>();
        testUser3Attributes.put("http://wso2.org/claims/givenname", "testUser");
        testUser3Attributes.put("http://wso2.org/claims/emailaddress", "testUser3@wso2.com");
        testUser3.setAttributes(testUser3Attributes);
        users.add(testUser3);

        org.wso2.carbon.user.core.common.User testUser4 = new org.wso2.carbon.user.core.common.User(UUID.randomUUID()
                .toString(), "testUser4", "testUser4");
        Map<String, String> testUser4Attributes = new HashMap<>();
        testUser4Attributes.put("http://wso2.org/claims/givenname", "testUserNew");
        testUser4Attributes.put("http://wso2.org/claims/emailaddress", "testUser4@wso2.com");
        testUser4.setAttributes(testUser4Attributes);
        users.add(testUser4);

        org.wso2.carbon.user.core.common.User testUser5 = new org.wso2.carbon.user.core.common.User(UUID.randomUUID()
                .toString(), "testUser5", "testUser5");
        Map<String, String> testUser5Attributes = new HashMap<>();
        testUser5Attributes.put("http://wso2.org/claims/givenname", "testUserNew");
        testUser5Attributes.put("http://wso2.org/claims/emailaddress", "testUser2@wso2.com");
        testUser5.setAttributes(testUser5Attributes);
        users.add(testUser5);

        return new Object[][]{

                // Following are the arguments passed from the data provider respectively.
                // List of all the existing users in the user store.
                // Filter criteria.
                // Filtered user list for the given user criteria considering the pagination parameter.
                // Filtered user list for the given user criteria without considering the pagination parameter.
                // Whether the scim2.consider_total_records_for_total_results_of_ldap is enabled or not.
                // Whether the scim2.consider_max_limit_for_total_results is enabled or not.
                // Domain name.
                // Limit (items per page).
                // Configured value for PROPERTY_MAX_USER_LIST of the user store manager.
                // Length of the expected result array.
                // value of the 'totalResult'.

                {users, "name.givenName eq testUser",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser1);
                            add(testUser2);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser1);
                            add(testUser2);
                            add(testUser3);
                        }}),
                        true, false, "PRIMARY", 2, 4, 2, 3},
                {users, "name.givenName eq testUser",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser1);
                            add(testUser2);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser1);
                            add(testUser2);
                            add(testUser3);
                        }}),
                        false, false, "PRIMARY", 2, 4, 2, 2},

                {users, "name.givenName eq testUser",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser1);
                            add(testUser2);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser1);
                            add(testUser2);
                            add(testUser3);
                        }}),
                        true, false, "SECONDARY", 2, 4, 2, 3},
                {users, "name.givenName eq testUser",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser1);
                            add(testUser2);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser1);
                            add(testUser2);
                            add(testUser3);
                        }}),
                        true, true, "SECONDARY", 2, 4, 2, 3},

                {users, "name.givenName sw testUser and name.givenName co New",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4);
                            add(testUser5);
                        }}),
                        true, false, "PRIMARY", 1, 4, 1, 2},
                {users, "name.givenName sw testUser and name.givenName co New",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4);
                            add(testUser5);
                        }}),
                        false, false, "PRIMARY", 1, 4, 1, 1},

                {users, "name.givenName sw testUser and name.givenName co New",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4);
                            add(testUser5);
                        }}),
                        true, false, "SECONDARY", 1, 4, 1, 2},
                {users, "name.givenName sw testUser and name.givenName co New",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4);
                            add(testUser5);
                        }}),
                        false, false, "SECONDARY", 1, 4, 1, 2},
                {users, "userName ne testUser1",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3); add(testUser4); add(testUser5);
                        }}),
                        true,  false, "PRIMARY",  2, 4, 2, 4},
                {users, "userName ne testUser1",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3); add(testUser4); add(testUser5);
                        }}),
                        false, false, "PRIMARY",  2, 4, 2, 2},
                {users, "userName ne testUser1",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3); add(testUser4); add(testUser5);
                        }}),
                        true,  false, "SECONDARY", 2, 4, 2, 4},
                {users, "userName ne testUser1",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3); add(testUser4); add(testUser5);
                        }}),
                        true,  true,  "SECONDARY", 2, 4, 2, 4},
                {users, "name.givenName ne testUser",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4); add(testUser5);
                        }}),
                        true,  false, "PRIMARY",  1, 4, 1, 2},
                {users, "name.givenName ne testUser",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4); add(testUser5);
                        }}),
                        false, false, "PRIMARY",  1, 4, 1, 1},
                {users, "userName ne testUser1 and name.givenName ne testUser",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4); add(testUser5);
                        }}),
                        true,  false, "PRIMARY",  1, 4, 1, 2},
                {users, "userName ne testUser1 and name.givenName ne testUser",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser4); add(testUser5);
                        }}),
                        false, false, "PRIMARY",  1, 4, 1, 1},
                // 'testUser1' is assumed to be part of the admin group.
                {users, "groups ne admin",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3); add(testUser4); add(testUser5);
                        }}),
                        true,  false, "PRIMARY",  2, 4, 2, 4},
                {users, "groups ne admin",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser1); add(testUser2);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3); add(testUser4); add(testUser5);
                        }}),
                        false, false, "PRIMARY",  2, 4, 2, 2},
                {users, "groups ne admin",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3); add(testUser4); add(testUser5);
                        }}),
                        true,  false, "SECONDARY", 2, 4, 2, 4},
                {users, "groups ne admin",
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3);
                        }}),
                        new PaginatedUserResponse(new ArrayList<org.wso2.carbon.user.core.common.User>() {{
                            add(testUser2); add(testUser3); add(testUser4); add(testUser5);
                        }}),
                        true,  true,  "SECONDARY", 2, 4, 2, 4},
        };
    }

    private ClaimMapping[] getTestClaimMappings() {

        ClaimMapping[] claimMappings = new ClaimMapping[3];

        Claim claim1 = new Claim();
        claim1.setClaimUri("urn:ietf:params:scim:schemas:core:2.0:User:userName");
        ClaimMapping claimMapping1 = new ClaimMapping();
        claimMapping1.setClaim(claim1);
        claimMapping1.setMappedAttribute("PRIMARY", "http://wso2.org/claims/username");
        claimMapping1.setMappedAttribute("SECONDARY", "http://wso2.org/claims/username");
        claimMappings[0] = claimMapping1;

        Claim claim2 = new Claim();
        claim2.setClaimUri("urn:ietf:params:scim:schemas:core:2.0:User:emails");
        ClaimMapping claimMapping2 = new ClaimMapping();
        claimMapping2.setClaim(claim2);
        claimMapping2.setMappedAttribute("PRIMARY", "http://wso2.org/claims/emailaddress");
        claimMapping2.setMappedAttribute("SECONDARY", "http://wso2.org/claims/emailaddress");
        claimMappings[1] = claimMapping2;

        Claim claim3 = new Claim();
        claim3.setClaimUri("urn:ietf:params:scim:schemas:core:2.0:User:name.givenName");
        ClaimMapping claimMapping3 = new ClaimMapping();
        claimMapping3.setClaim(claim3);
        claimMapping3.setMappedAttribute("PRIMARY", "http://wso2.org/claims/givenname");
        claimMapping3.setMappedAttribute("SECONDARY", "http://wso2.org/claims/givenname");
        claimMappings[2] = claimMapping3;

        return claimMappings;
    }

    @Test(dataProvider = "getSearchAttribute")
    public void testGetSearchAttribute(String attributeName, String attributeValue, String expectedValue)
            throws Exception {

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);

        String searchAttribute = Whitebox
                .invokeMethod(scimUserManager, "getSearchAttribute", attributeName, SCIMCommonConstants.CO,
                        attributeValue, "*");

        assertEquals(searchAttribute, expectedValue);
    }

    @DataProvider(name = "getSearchAttribute")
    public Object[][] getSearchAttribute() {

        return new Object[][]{
                {SCIMConstants.UserSchemaConstants.USER_NAME_URI, "user", "*user*"},
                {SCIMConstants.UserSchemaConstants.USER_NAME_URI, "PRIMARY/testUser", "PRIMARY/*testUser*"}
        };
    }

    @Test(dataProvider = "listApplicationRoles")
    public void testListApplicationRolesWithDomainParam(Map<String, Boolean> requiredAttributes, String[] roles,
                                                        Map<String, String> attributes) throws Exception {

        when(mockedUserStoreManager.getRoleNames(anyString(), anyInt(), anyBoolean(), anyBoolean(), anyBoolean()))
                .thenReturn(roles);
        for (String role : roles) {
            when(mockedUserStoreManager.getGroupByGroupName(role, null)).
                    thenReturn(buildUserCoreGroupResponse(role, "123456789", null));
        }
        when(mockedGroupDAO.isExistingGroup(anyString(), anyInt())).thenReturn(true);
        when(mockedGroupDAO.getSCIMGroupAttributes(anyInt(), anyString())).thenReturn(attributes);
        userCoreUtil = mockStatic(UserCoreUtil.class);
        userCoreUtil.when(() -> UserCoreUtil.isEveryoneRole("role", mockedRealmConfig)).thenReturn(false);
        scimCommonUtils.when(() -> SCIMCommonUtils.getSCIMGroupURL()).thenReturn("https://localhost:9443/scim2/Groups");

        try (MockedConstruction<SCIMGroupHandler> mocked = mockConstruction(SCIMGroupHandler.class,
                (mock, context) -> {
                    when(mock.listSCIMRoles()).thenReturn(new HashSet<>(Arrays.asList(roles)));
                })) {

            CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME = true;
            identityUtil.when(() -> IdentityUtil.extractDomainFromName(anyString())).thenReturn("Application");
            SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
            GroupsGetResponse groupsResponse = scimUserManager
                    .listGroupsWithGET(null, 1, null, null, null, "Application", requiredAttributes);

            assertEquals(groupsResponse.getGroups().get(0).getDisplayName(), "Application/Apple");
            assertEquals(groupsResponse.getGroups().get(1).getDisplayName(), "Application/MyApp");
            assertEquals(groupsResponse.getGroups().size(), 2);
        }
        userCoreUtil.close();
    }

    @DataProvider(name = "listApplicationRoles")
    public Object[][] listApplicationRoles() {

        Map<String, Boolean> requiredAttributes = new HashMap<>();
        requiredAttributes.put("urn:ietf:params:scim:schemas:core:2.0:Group:members.value", true);
        requiredAttributes.put("urn:ietf:params:scim:schemas:core:2.0:id", false);
        requiredAttributes.put("urn:ietf:params:scim:schemas:core:2.0:meta.created", false);
        requiredAttributes.put("urn:ietf:params:scim:schemas:core:2.0:meta.lastModified", false);
        requiredAttributes.put("urn:ietf:params:scim:schemas:core:2.0:meta.version", false);
        requiredAttributes.put("urn:ietf:params:scim:schemas:core:2.0:meta.location", false);
        requiredAttributes.put("urn:ietf:params:scim:schemas:core:2.0:externalId", false);
        requiredAttributes.put("urn:ietf:params:scim:schemas:core:2.0:meta.resourceType", false);
        requiredAttributes.put("urn:ietf:params:scim:schemas:core:2.0:Group:members.$ref", true);
        requiredAttributes.put("urn:ietf:params:scim:schemas:core:2.0:Group:members.type", true);
        requiredAttributes.put("urn:ietf:params:scim:schemas:core:2.0:Group:members.display", true);
        requiredAttributes.put("urn:ietf:params:scim:schemas:core:2.0:Group:displayName", true);

        Map<String, String> attributes = new HashMap<>();
        attributes.put("urn:ietf:params:scim:schemas:core:2.0:id", "25850849-eb62-476a-a3ff-641b81cbd251");

        String[] roles = {"Application/Apple", "Application/MyApp"};
        return new Object[][]{
                {requiredAttributes, roles, attributes}
        };
    }

    @Test(dataProvider = "applicationDomainWithFilters")
    public void testFilterApplicationRolesWithDomainParam(String filter, String[] roles, Map<String, String> attributes)
            throws Exception {

        ExpressionNode node = new ExpressionNode(filter);
        Map<String, Boolean> requiredAttributes = null;
        when(mockedUserStoreManager.getRoleNames(anyString(), anyInt(), anyBoolean(), anyBoolean(), anyBoolean()))
                .thenReturn(roles);
        when(mockedUserStoreManager.isExistingRole(anyString(), anyBoolean())).thenReturn(true);
        for(String role: roles){
            when(mockedUserStoreManager.getGroupByGroupName(role, null)).
                    thenReturn(buildUserCoreGroupResponse(role, "123456", "dummyDomain"));
        }
        userCoreUtil = mockStatic(UserCoreUtil.class);
        userCoreUtil.when(() -> UserCoreUtil.isEveryoneRole("role", mockedRealmConfig)).thenReturn(false);
        when(mockedGroupDAO.isExistingGroup(anyString(), anyInt())).thenReturn(true);
        when(mockedGroupDAO.getSCIMGroupAttributes(anyInt(), anyString())).thenReturn(attributes);
        scimCommonUtils.when(() -> SCIMCommonUtils.getSCIMGroupURL()).thenReturn("https://localhost:9443/scim2/Groups");

        CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME = true;
        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockedRealmConfig);
        identityUtil.when(() -> IdentityUtil.extractDomainFromName(anyString())).thenReturn("Application");
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager, mockedClaimManager);
        GroupsGetResponse groupsResponse = scimUserManager
                .listGroupsWithGET(node, 1, null, null, null, "Application", requiredAttributes);

        assertEquals(groupsResponse.getGroups().get(0).getDisplayName(), "Application/MyApp");
        assertEquals(groupsResponse.getGroups().size(), 1);
        userCoreUtil.close();
    }

    @DataProvider(name = "applicationDomainWithFilters")
    public Object[][] applicationDomainWithFilters() {

        String startsWithFilter = "filter urn:ietf:params:scim:schemas:core:2.0:Group:displayName sw My";
        String equalsFilter = "filter urn:ietf:params:scim:schemas:core:2.0:Group:displayName eq MyApp";
        String[] roles = {"Application/MyApp"};
        Map<String, String> attributes = new HashMap<>();
        attributes.put("urn:ietf:params:scim:schemas:core:2.0:id", "25850849-eb62-476a-a3ff-641b81cbd251");

        return new Object[][]{
                {startsWithFilter, roles, attributes},
                {equalsFilter, roles, attributes}
        };
    }

    @Test
    public void testGetEnterpriseUserSchemaWhenEnabled() throws Exception {

        String externalClaimURI = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

        Map<String, String> properties = new HashMap<String, String>() {{
            put("ReadOnly", "true");
            put("SupportedByDefault", "true");
            put("Description", "sample");
            put("Required", "true");
        }};
        Map<String, String> notSupportedByDefaultProperties = new HashMap<String, String>() {{
            put("ReadOnly", "true");
            put("SupportedByDefault", "false");
            put("Description", "sample");
            put("Required", "true");
        }};

        List<LocalClaim> localClaimMap = new ArrayList<LocalClaim>() {{
            add(new LocalClaim("sample/department", new ArrayList<AttributeMapping>(), properties));
            add(new LocalClaim("sample/organization", new ArrayList<AttributeMapping>(),
                    notSupportedByDefaultProperties));
            add(new LocalClaim("sample/manager", new ArrayList<AttributeMapping>(), properties));
        }};
        List<ExternalClaim> externalClaimMap = new ArrayList<ExternalClaim>() {{
            add(new ExternalClaim(externalClaimURI, externalClaimURI + ":department",
                    "sample/department"));
            add(new ExternalClaim(externalClaimURI, externalClaimURI + ":organization",
                    "sample/organization"));
            add(new ExternalClaim(externalClaimURI, externalClaimURI + ":manager",
                    "sample/manager"));
        }};

        when(mockClaimMetadataManagementService
                .getExternalClaims(SCIMCommonConstants.SCIM_ENTERPRISE_USER_CLAIM_DIALECT,
                        MultitenantConstants.SUPER_TENANT_DOMAIN_NAME)).thenReturn(externalClaimMap);
        when(mockClaimMetadataManagementService.getLocalClaims(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME))
                .thenReturn(localClaimMap);
        scimCommonUtils.when(() -> SCIMCommonUtils.isUserExtensionEnabled()).thenReturn(true);

        SCIMUserSchemaExtensionBuilder sb = spy(new SCIMUserSchemaExtensionBuilder());
        scimUserSchemaExtensionBuilder.when(() -> SCIMUserSchemaExtensionBuilder.getInstance()).thenReturn(sb);
        when(sb.getExtensionSchema()).thenReturn(mockedSCIMAttributeSchema);
        when(mockedSCIMAttributeSchema.getSubAttributeSchema(anyString())).thenReturn(mockedAttributeSchema);
        when(mockedAttributeSchema.getType()).thenReturn(SCIMDefinitions.DataType.STRING);

        SCIMUserManager userManager = new SCIMUserManager(mockedUserStoreManager, mockClaimMetadataManagementService,
                MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        assertEquals(userManager.getEnterpriseUserSchema().size(), 2);
    }

    @Test
    public void testGetSystemUserSchema() throws Exception {

        JSONArray canonicalValues = new JSONArray();

        JSONObject localUser = new JSONObject();
        localUser.put("value", "LOCAL");
        localUser.put("displayValue", "Local User");

        JSONObject federatedUser = new JSONObject();
        federatedUser.put("value", "FEDERATED");
        federatedUser.put("displayValue", "Federated User");

        canonicalValues.put(localUser);
        canonicalValues.put(federatedUser);

        Map<String, String> properties = new HashMap<String, String>() {{
            put("ReadOnly", "true");
            put("SupportedByDefault", "true");
            put("Description", "sample");
            put("Required", "true");
            put("DataType", "Integer");
            put("canonicalValues", canonicalValues.toString());
            put("inputFormat", "{\"inputType\" : \"dropdown\"}");
        }};

        List<LocalClaim> localClaimMap = new ArrayList<LocalClaim>() {{
            add(new LocalClaim("userType", new ArrayList<>(), properties));
        }};
        List<ExternalClaim> externalClaimMap = new ArrayList<ExternalClaim>() {{
            add(new ExternalClaim(SCIMCommonConstants.SCIM_SYSTEM_USER_CLAIM_DIALECT,
                    SCIMCommonConstants.SCIM_SYSTEM_USER_CLAIM_DIALECT + ":userType",
                    "userType"));
        }};

        when(mockClaimMetadataManagementService
                .getExternalClaims(SCIMCommonConstants.SCIM_SYSTEM_USER_CLAIM_DIALECT,
                        MultitenantConstants.SUPER_TENANT_DOMAIN_NAME)).thenReturn(externalClaimMap);
        when(mockClaimMetadataManagementService.getLocalClaims(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME))
                .thenReturn(localClaimMap);
        scimCommonUtils.when(SCIMCommonUtils::isUserExtensionEnabled).thenReturn(true);

        SCIMUserManager userManager = new SCIMUserManager(mockedUserStoreManager, mockClaimMetadataManagementService,
                MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        List<Attribute> systemSchema = userManager.getSystemUserSchema();
        assertEquals(systemSchema.size(), 1);
        JSONObject jsonObject = systemSchema.get(0).getAttributeJSONArray("canonicalValues").getJSONObject(0);
        assertEquals(jsonObject.get("displayValue"), canonicalValues.getJSONObject(0).get("displayValue"));

        jsonObject = systemSchema.get(0).getAttributeJSONProperty("inputFormat");
        assertEquals(jsonObject.get("inputType"), "dropdown");
    }

    @Test
    public void testGetEnterpriseUserSchemaWhenDisabled() throws Exception {

        scimCommonUtils.when(SCIMCommonUtils::isUserExtensionEnabled).thenReturn(false);
        SCIMUserManager userManager = new SCIMUserManager(mockedUserStoreManager, mockClaimMetadataManagementService,
                MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        assertNull(userManager.getEnterpriseUserSchema());
    }

    @Test
    public void testUpdateUserWithUsernameChange() throws Exception {

        // When IS supports username change through SCIM user
        // update this test will no longer be needed.

        User oldUser = new User();
        oldUser.setUserName("oldUser");

        User newUser = new User();
        newUser.setUserName("newUser");
        newUser.setId("newUserId");

        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(null);

        SCIMUserManager scimUserManager = spy(new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME));
        resourceManagerUtil.when(() -> ResourceManagerUtil.getAllAttributeURIs(Mockito.any()))
                .thenReturn(new HashMap<>());
        doReturn(oldUser).when(scimUserManager).getUser(anyString(), anyMap());
        when(IdentityUtil.isUserStoreInUsernameCaseSensitive(anyString())).thenReturn(true);

        boolean hasExpectedBehaviour = false;
        try {
            scimUserManager.updateUser(newUser, null);
        } catch (BadRequestException e) {
            if (ResponseCodeConstants.MUTABILITY.equals(e.getScimType())) {
                hasExpectedBehaviour = true;
            }
        }

        assertTrue(hasExpectedBehaviour, "UserName claim update is not properly handled.");
    }

    @Test
    public void testUpdateUserWithActionFailure() throws Exception {

        User oldUser = new User();
        oldUser.setUserName("oldUser");

        User newUser = new User();
        newUser.setUserName("oldUser");
        newUser.setId("oldUserId");
        newUser.setPassword("newPassword");

        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(null);

        SCIMUserManager scimUserManager = spy(new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME));
        doReturn(oldUser).when(scimUserManager).getUser(anyString(), anyMap());

        Map<String, String> scimToLocalClaimsMap = new HashMap<>();
        scimToLocalClaimsMap.put(SCIMConstants.CommonSchemaConstants.ID_URI, USERID_LOCAL_CLAIM);
        when(SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimsMap);

        UserActionExecutionClientException userActionExecutionClientException = new UserActionExecutionClientException(
                UserActionError.PRE_UPDATE_PASSWORD_ACTION_EXECUTION_FAILED,
                TEST_PRE_PASSWORD_ACTION_FAILURE_MESSAGE,
                TEST_PRE_PASSWORD_ACTION_FAILURE_DESCRIPTION);
        PrivilegedActionException privilegedActionException =
                new PrivilegedActionException(userActionExecutionClientException);
        InvocationTargetException invocationTargetException = new InvocationTargetException(privilegedActionException);
        UserStoreClientException userStoreClientException = new UserStoreClientException(
                TEST_PRE_PASSWORD_ACTION_FAILURE_MESSAGE,
                UserActionError.PRE_UPDATE_PASSWORD_ACTION_EXECUTION_FAILED, invocationTargetException);
        doReturn(true).when(mockedUserStoreManager).isExistingUserWithID(anyString());
        doThrow(userStoreClientException)
                .when(mockedUserStoreManager).updateCredentialByAdminWithID(anyString(), any());
        IdentityContext.getThreadLocalIdentityContext().setActor(new UserActor.Builder()
                .userId("user-id")
                .username("user-name")
                .build());

        try {
            scimUserManager.updateUser(newUser, Collections.emptyMap());
        } catch (Exception e) {
            assertTrue(e instanceof BadRequestException);
            BadRequestException badRequestException = (BadRequestException) e;
            assertEquals(badRequestException.getScimType(), TEST_PRE_PASSWORD_ACTION_FAILURE_MESSAGE);
            assertEquals(badRequestException.getDetail(), TEST_PRE_PASSWORD_ACTION_FAILURE_DESCRIPTION);
            assertEquals(badRequestException.getStatus(), HttpServletResponse.SC_BAD_REQUEST);
        }

        try {
            scimUserManager.updateUser(newUser, Collections.emptyMap(), Collections.emptyList());
        } catch (Exception e) {
            assertTrue(e instanceof BadRequestException);
            BadRequestException badRequestException = (BadRequestException) e;
            assertEquals(badRequestException.getScimType(), TEST_PRE_PASSWORD_ACTION_FAILURE_MESSAGE);
            assertEquals(badRequestException.getDetail(), TEST_PRE_PASSWORD_ACTION_FAILURE_DESCRIPTION);
            assertEquals(badRequestException.getStatus(), HttpServletResponse.SC_BAD_REQUEST);
        }
        IdentityContext.destroyCurrentContext();
    }

    @Test
    public void testUpdateMeThrowsBadRequestWhenDisablePasswordUpdateInMeEndpointEnabled() throws Exception {

        User user = new User();
        user.setPassword("Password@123");

        SCIMUserManager scimUserManager = spy(new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME));

        CompatibilitySettingsManagerImpl compatibilitySettingsManager = mock(CompatibilitySettingsManagerImpl.class);
        CompatibilitySetting compatibilitySetting = mock(CompatibilitySetting.class, Mockito.RETURNS_DEEP_STUBS);

        scimCommonComponentHolder.when(SCIMCommonComponentHolder::getCompatibilitySettingsManager)
                .thenReturn(compatibilitySettingsManager);
        when(compatibilitySettingsManager.getCompatibilitySettingsByGroupAndSetting(
                eq(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME),
                eq(COMPATIBILITY_SETTING_GROUP_SCIM2),
                eq(COMPATIBILITY_SETTING_DISABLE_PASSWORD_UPDATE_IN_ME_ENDPOINT)))
                .thenReturn(compatibilitySetting);
        when(compatibilitySetting.getCompatibilitySettings()
                .get(COMPATIBILITY_SETTING_GROUP_SCIM2)
                .getSettingValue(COMPATIBILITY_SETTING_DISABLE_PASSWORD_UPDATE_IN_ME_ENDPOINT))
                .thenReturn("true");

        Assert.expectThrows(BadRequestException.class,
                () -> scimUserManager.updateMe(user, Collections.emptyMap()));

        verify(scimUserManager, never()).updateUser(any(User.class), anyMap());
    }

    @Test
    public void testUpdateMeContinuesWhenDisablePasswordUpdateInMeEndpointDisabled() throws Exception {

        User user = new User();
        user.setPassword("Password@123");
        User updatedUser = new User();

        SCIMUserManager scimUserManager = spy(new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME));
        doReturn(updatedUser).when(scimUserManager).updateUser(any(User.class), anyMap());

        CompatibilitySettingsManagerImpl compatibilitySettingsManager = mock(CompatibilitySettingsManagerImpl.class);
        CompatibilitySetting compatibilitySetting = mock(CompatibilitySetting.class, Mockito.RETURNS_DEEP_STUBS);

        scimCommonComponentHolder.when(SCIMCommonComponentHolder::getCompatibilitySettingsManager)
                .thenReturn(compatibilitySettingsManager);
        when(compatibilitySettingsManager.getCompatibilitySettingsByGroupAndSetting(
                eq(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME),
                eq(COMPATIBILITY_SETTING_GROUP_SCIM2),
                eq(COMPATIBILITY_SETTING_DISABLE_PASSWORD_UPDATE_IN_ME_ENDPOINT)))
                .thenReturn(compatibilitySetting);
        when(compatibilitySetting.getCompatibilitySettings()
                .get(COMPATIBILITY_SETTING_GROUP_SCIM2)
                .getSettingValue(COMPATIBILITY_SETTING_DISABLE_PASSWORD_UPDATE_IN_ME_ENDPOINT))
                .thenReturn("false");

        User result = scimUserManager.updateMe(user, Collections.emptyMap());

        assertTrue(result == updatedUser);
        verify(scimUserManager, times(1)).updateUser(any(User.class), anyMap());
    }

    @Test
    public void testUpdateMeContinuesWhenCompatibilitySettingRetrievalFails() throws Exception {

        User user = new User();
        user.setPassword("Password@123");
        User updatedUser = new User();

        SCIMUserManager scimUserManager = spy(new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME));
        doReturn(updatedUser).when(scimUserManager).updateUser(any(User.class), anyMap());

        CompatibilitySettingsManagerImpl compatibilitySettingsManager = mock(CompatibilitySettingsManagerImpl.class);
        scimCommonComponentHolder.when(SCIMCommonComponentHolder::getCompatibilitySettingsManager)
                .thenReturn(compatibilitySettingsManager);
        when(compatibilitySettingsManager.getCompatibilitySettingsByGroupAndSetting(
                eq(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME),
                eq(COMPATIBILITY_SETTING_GROUP_SCIM2),
                eq(COMPATIBILITY_SETTING_DISABLE_PASSWORD_UPDATE_IN_ME_ENDPOINT)))
                .thenThrow(mock(CompatibilitySettingException.class));

        User result = scimUserManager.updateMe(user, Collections.emptyMap());

        assertTrue(result == updatedUser);
        verify(scimUserManager, times(1)).updateUser(any(User.class), anyMap());
    }

    @DataProvider(name = "readOnlyAttributesValidationData")
    public Object[][] readOnlyAttributesValidationData() {

        String endUserProfile = ClaimConstants.DefaultAllowedClaimProfile.END_USER.getProfileName();
        String consoleProfile = ClaimConstants.DefaultAllowedClaimProfile.CONSOLE.getProfileName();
        return new Object[][]{
                // Initiating persona, enforce setting value, is Me endpoint block list checked, validated profile.
                {Flow.InitiatingPersona.USER, "true", true, endUserProfile},
                {Flow.InitiatingPersona.USER, "false", true, null},
                {Flow.InitiatingPersona.ADMIN, "true", false, consoleProfile},
                {Flow.InitiatingPersona.ADMIN, "false", false, null},
                {Flow.InitiatingPersona.APPLICATION, "true", false, consoleProfile},
                {Flow.InitiatingPersona.APPLICATION, "false", false, null},
                {Flow.InitiatingPersona.SYSTEM, "true", false, null}
        };
    }

    @Test(dataProvider = "readOnlyAttributesValidationData")
    public void testValidateClaimsBeingUpdated(Flow.InitiatingPersona initiatingPersona, String enforceSettingValue,
                                               boolean isMeEndpointBlockListChecked, String validatedProfile)
            throws Exception {

        mockEnforceReadOnlyAttributesSetting(enforceSettingValue);
        Set<String> claimsBeingUpdated = new HashSet<>(Collections.singletonList("http://wso2.org/claims/mobile"));

        invokeValidateClaimsBeingUpdated(initiatingPersona, claimsBeingUpdated);

        scimCommonUtils.verify(() -> SCIMCommonUtils.validateBlockedClaimsForMeEndpoint(claimsBeingUpdated),
                times(isMeEndpointBlockListChecked ? 1 : 0));
        if (validatedProfile != null) {
            scimCommonUtils.verify(() -> SCIMCommonUtils.validateReadOnlyClaimsForAttributeProfile(
                    claimsBeingUpdated, validatedProfile, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME), times(1));
        } else {
            scimCommonUtils.verify(() -> SCIMCommonUtils.validateReadOnlyClaimsForAttributeProfile(
                    anySet(), anyString(), anyString()), never());
        }
    }

    @Test
    public void testValidateClaimsBeingUpdatedPropagatesReadOnlyClaimError() throws Exception {

        mockEnforceReadOnlyAttributesSetting("true");
        Set<String> claimsBeingUpdated = new HashSet<>(Collections.singletonList("http://wso2.org/claims/mobile"));
        BadRequestException readOnlyClaimError = new BadRequestException(
                "The following claims are read-only and cannot be updated: http://wso2.org/claims/mobile",
                ResponseCodeConstants.MUTABILITY);
        scimCommonUtils.when(() -> SCIMCommonUtils.validateReadOnlyClaimsForAttributeProfile(
                anySet(), anyString(), anyString())).thenThrow(readOnlyClaimError);

        try {
            invokeValidateClaimsBeingUpdated(Flow.InitiatingPersona.APPLICATION, claimsBeingUpdated);
            Assert.fail("Expected BadRequestException to be thrown.");
        } catch (InvocationTargetException e) {
            assertTrue(e.getCause() == readOnlyClaimError);
        }
    }

    @Test
    public void testValidateClaimsBeingUpdatedWhenCompatibilitySettingRetrievalFails() throws Exception {

        CompatibilitySettingsService compatibilitySettingsService = mock(CompatibilitySettingsService.class);
        scimCommonComponentHolder.when(SCIMCommonComponentHolder::getCompatibilitySettingsService)
                .thenReturn(compatibilitySettingsService);
        when(compatibilitySettingsService.getCompatibilitySettingsByGroupAndSetting(
                eq(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME),
                eq(COMPATIBILITY_SETTING_GROUP_SCIM2),
                eq(COMPATIBILITY_SETTING_ENFORCE_READ_ONLY_ATTRIBUTES)))
                .thenThrow(mock(CompatibilitySettingException.class));

        invokeValidateClaimsBeingUpdated(Flow.InitiatingPersona.ADMIN,
                new HashSet<>(Collections.singletonList("http://wso2.org/claims/mobile")));

        scimCommonUtils.verify(() -> SCIMCommonUtils.validateReadOnlyClaimsForAttributeProfile(
                anySet(), anyString(), anyString()), never());
    }

    @DataProvider(name = "restrictedClaimsRemovalData")
    public Object[][] restrictedClaimsRemovalData() {

        String endUserProfile = ClaimConstants.DefaultAllowedClaimProfile.END_USER.getProfileName();
        String consoleProfile = ClaimConstants.DefaultAllowedClaimProfile.CONSOLE.getProfileName();
        return new Object[][]{
                // Initiating persona, checked profile, is Me endpoint block list checked.
                {Flow.InitiatingPersona.USER, endUserProfile, true},
                {Flow.InitiatingPersona.ADMIN, consoleProfile, false},
                {Flow.InitiatingPersona.APPLICATION, consoleProfile, false},
                {Flow.InitiatingPersona.SYSTEM, null, false}
        };
    }

    @Test(dataProvider = "restrictedClaimsRemovalData")
    public void testRemoveRestrictedClaimsFromUpdate(Flow.InitiatingPersona initiatingPersona,
                                                     String checkedProfile, boolean isMeEndpointBlockListChecked)
            throws Exception {

        scimCommonUtils.when(() -> SCIMCommonUtils.getReadOnlyClaimsForAttributeProfile(anySet(), anyString(),
                anyString())).thenReturn(Arrays.asList("http://wso2.org/claims/department",
                "http://wso2.org/claims/identity/preferredMFAOption"));
        scimCommonUtils.when(() -> SCIMCommonUtils.getBlockedClaimsForMeEndpoint(anySet()))
                .thenReturn(Collections.singletonList("http://wso2.org/claims/identity/emailVerified"));
        Map<String, String> userClaimsToBeAdded = new HashMap<>();
        userClaimsToBeAdded.put("http://wso2.org/claims/department", "Engineering");
        Map<String, String> userClaimsToBeModified = new HashMap<>(userClaimsToBeAdded);
        userClaimsToBeModified.put("http://wso2.org/claims/mobile", "0771234567");
        Map<String, String> userClaimsToBeDeleted = new HashMap<>();
        userClaimsToBeDeleted.put("http://wso2.org/claims/identity/preferredMFAOption", "totp");
        userClaimsToBeDeleted.put("http://wso2.org/claims/identity/emailVerified", "true");
        userClaimsToBeDeleted.put("http://wso2.org/claims/country", "Sri Lanka");

        invokeRemoveRestrictedClaimsFromUpdate(initiatingPersona, userClaimsToBeAdded, userClaimsToBeModified,
                userClaimsToBeDeleted);

        scimCommonUtils.verify(() -> SCIMCommonUtils.getBlockedClaimsForMeEndpoint(anySet()),
                times(isMeEndpointBlockListChecked ? 1 : 0));
        if (checkedProfile != null) {
            scimCommonUtils.verify(() -> SCIMCommonUtils.getReadOnlyClaimsForAttributeProfile(anySet(),
                    eq(checkedProfile), eq(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME)), times(1));
            assertTrue(userClaimsToBeAdded.isEmpty());
            assertEquals(userClaimsToBeModified.keySet(),
                    Collections.singleton("http://wso2.org/claims/mobile"));
            assertEquals(userClaimsToBeDeleted.containsKey("http://wso2.org/claims/identity/emailVerified"),
                    !isMeEndpointBlockListChecked);
            assertFalse(userClaimsToBeDeleted.containsKey("http://wso2.org/claims/identity/preferredMFAOption"));
            assertTrue(userClaimsToBeDeleted.containsKey("http://wso2.org/claims/country"));
        } else {
            scimCommonUtils.verify(() -> SCIMCommonUtils.getReadOnlyClaimsForAttributeProfile(anySet(),
                    anyString(), anyString()), never());
            assertEquals(userClaimsToBeAdded.size(), 1);
            assertEquals(userClaimsToBeModified.size(), 2);
            assertEquals(userClaimsToBeDeleted.size(), 3);
        }
    }

    private void invokeRemoveRestrictedClaimsFromUpdate(Flow.InitiatingPersona initiatingPersona,
                                                        Map<String, String> userClaimsToBeAdded,
                                                        Map<String, String> userClaimsToBeModified,
                                                        Map<String, String> userClaimsToBeDeleted) throws Exception {

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        Method removeRestrictedClaimsFromUpdate = SCIMUserManager.class.getDeclaredMethod(
                "removeRestrictedClaimsFromUpdate", User.class, Flow.InitiatingPersona.class, Set.class, Map.class,
                Map.class, Map.class);
        removeRestrictedClaimsFromUpdate.setAccessible(true);
        User user = new User();
        user.setId(UUID.randomUUID().toString());
        Set<String> claimsBeingUpdated = new HashSet<>(userClaimsToBeModified.keySet());
        claimsBeingUpdated.addAll(userClaimsToBeDeleted.keySet());
        removeRestrictedClaimsFromUpdate.invoke(scimUserManager, user, initiatingPersona, claimsBeingUpdated,
                userClaimsToBeAdded, userClaimsToBeModified, userClaimsToBeDeleted);
    }

    private void mockEnforceReadOnlyAttributesSetting(String settingValue) throws Exception {

        CompatibilitySettingsService compatibilitySettingsService = mock(CompatibilitySettingsService.class);
        scimCommonComponentHolder.when(SCIMCommonComponentHolder::getCompatibilitySettingsService)
                .thenReturn(compatibilitySettingsService);
        CompatibilitySettingGroup settingGroup = new CompatibilitySettingGroup();
        settingGroup.setSettingGroup(COMPATIBILITY_SETTING_GROUP_SCIM2);
        settingGroup.addSetting(COMPATIBILITY_SETTING_ENFORCE_READ_ONLY_ATTRIBUTES, settingValue);
        CompatibilitySetting compatibilitySetting = new CompatibilitySetting();
        compatibilitySetting.addCompatibilitySetting(settingGroup);
        when(compatibilitySettingsService.getCompatibilitySettingsByGroupAndSetting(
                eq(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME),
                eq(COMPATIBILITY_SETTING_GROUP_SCIM2),
                eq(COMPATIBILITY_SETTING_ENFORCE_READ_ONLY_ATTRIBUTES)))
                .thenReturn(compatibilitySetting);
    }

    private void invokeValidateClaimsBeingUpdated(Flow.InitiatingPersona initiatingPersona,
                                                  Set<String> claimsBeingUpdated) throws Exception {

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        Method validateClaimsBeingUpdated = SCIMUserManager.class.getDeclaredMethod("validateClaimsBeingUpdated",
                Flow.InitiatingPersona.class, Set.class);
        validateClaimsBeingUpdated.setAccessible(true);
        validateClaimsBeingUpdated.invoke(scimUserManager, initiatingPersona, claimsBeingUpdated);
    }

    @DataProvider(name = "temporalDataTypes")
    public Object[][] temporalDataTypes() throws Exception {

        return new Object[][]{
                {SCIMDefinitions.DataType.DATE},
                {SCIMDefinitions.DataType.DATE_TIME},
                {SCIMDefinitions.DataType.EPOCH}
        };
    }

    @Test(dataProvider = "temporalDataTypes")
    public void testGetUserSchemaForTemporalDataTypes(SCIMDefinitions.DataType dataType) throws Exception {

        String claimDialectUri = SCIMCommonConstants.SCIM_USER_CLAIM_DIALECT;

        Map<String, String> claimProperties = new HashMap<String, String>() {{
            put("SupportedByDefault", "true");
            put("dataType", dataType.name());
        }};
        if (dataType.equals(SCIMDefinitions.DataType.DATE)) {
            claimProperties.put("inputFormat", "{\"inputType\" : \"date_picker\"}");
        }

        List<LocalClaim> localClaimList = new ArrayList<LocalClaim>() {{
            add(new LocalClaim("http://wso2.org/claims/created", null, claimProperties));
        }};

        List<ExternalClaim> externalClaimList = new ArrayList<ExternalClaim>() {{
            add(new ExternalClaim(claimDialectUri, claimDialectUri + ":created", 
                    "http://wso2.org/claims/created"));
        }};

        when(mockClaimMetadataManagementService.getExternalClaims(SCIMCommonConstants.SCIM_USER_CLAIM_DIALECT,
                MultitenantConstants.SUPER_TENANT_DOMAIN_NAME)).thenReturn(externalClaimList);
        when(mockClaimMetadataManagementService.getLocalClaims(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME))
                .thenReturn(localClaimList);

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        List<Attribute> list = scimUserManager.getUserSchema();

        // Find the created attribute
        Attribute createdAttribute = null;
        for (Attribute attr : list) {
            if ("created".equals(attr.getName())) {
                createdAttribute = attr;
                break;
            }
        }

        assertNotNull(createdAttribute, "Created attribute should exist in schema");
        assertEquals(createdAttribute.getType(), dataType);

        // Verify that the inputFormat contains both the original inputType and the format from DataType
        if (dataType.equals(SCIMDefinitions.DataType.DATE)) {
            JSONObject inputFormat = createdAttribute.getAttributeJSONProperty("inputFormat");
            assertNotNull(inputFormat, "InputFormat should not be null");
            assertEquals(inputFormat.get("inputType"), "date_picker");
        }
    }

    @Test
    public void testGetUserSchema() throws Exception {

        String claimDialectUri = SCIMCommonConstants.SCIM_USER_CLAIM_DIALECT;

        Map<String, String> supportedByDefaultProperties = new HashMap<String, String>() {{
            put("SupportedByDefault", "true");
            put("ReadOnly", "true");
            put(ClaimConstants.SHARED_PROFILE_VALUE_RESOLVING_METHOD,
                    ClaimConstants.SharedProfileValueResolvingMethod.FROM_ORIGIN.getName());
        }};

        List<LocalClaim> localClaimList = new ArrayList<LocalClaim>() {{
            add(new LocalClaim(USERNAME_LOCAL_CLAIM, null, null));
            add(new LocalClaim(GIVEN_NAME_LOCAL_CLAIM, null, supportedByDefaultProperties));
            add(new LocalClaim(EMAIL_ADDRESS_LOCAL_CLAIM, null, supportedByDefaultProperties));
            add(new LocalClaim(NICK_AME_LOCAL_CLAIM, null, null));
        }};

        List<ExternalClaim> externalClaimList = new ArrayList<ExternalClaim>() {{
            add(new ExternalClaim(claimDialectUri, claimDialectUri + ":userName", USERNAME_LOCAL_CLAIM));
            add(new ExternalClaim(claimDialectUri, claimDialectUri + ":name.givenName", GIVEN_NAME_LOCAL_CLAIM));
            add(new ExternalClaim(claimDialectUri, claimDialectUri + ":emails", EMAIL_ADDRESS_LOCAL_CLAIM));
            add(new ExternalClaim(claimDialectUri, claimDialectUri + ":nickName", NICK_AME_LOCAL_CLAIM));
        }};

        when(mockClaimMetadataManagementService.getExternalClaims(SCIMCommonConstants.SCIM_USER_CLAIM_DIALECT,
                MultitenantConstants.SUPER_TENANT_DOMAIN_NAME)).thenReturn(externalClaimList);
        when(mockClaimMetadataManagementService.getLocalClaims(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME))
                .thenReturn(localClaimList);
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        List<Attribute> list = scimUserManager.getUserSchema();
        assertEquals(list.size(), 3);
        // First item is emails claim.
        assertEquals(list.get(0).getName(), "emails");
        assertEquals(list.get(0).getAttributeProperties().get(SHARED_PROFILE_VALUE_RESOLVING_METHOD_PROPERTY),
                ClaimConstants.SharedProfileValueResolvingMethod.FROM_ORIGIN.getName());
        // Second item is name claim.
        assertEquals(list.get(1).getName(), "name");
        assertFalse(list.get(1).getAttributeProperties().containsKey(SHARED_PROFILE_VALUE_RESOLVING_METHOD_PROPERTY));
        assertEquals(list.get(1).getSubAttribute("givenName").getAttributeProperties()
                        .get(SHARED_PROFILE_VALUE_RESOLVING_METHOD_PROPERTY),
                ClaimConstants.SharedProfileValueResolvingMethod.FROM_ORIGIN.getName());
        // Third item is userName claim.
        assertEquals(list.get(2).getName(), "userName");
        assertFalse(list.get(2).getAttributeProperties().containsKey(SHARED_PROFILE_VALUE_RESOLVING_METHOD_PROPERTY));
    }

    @Test
    public void testGetUserSchemaWithAttributeProfiles() throws Exception {

        String claimDialectUri = SCIMCommonConstants.SCIM_USER_CLAIM_DIALECT;

        String consoleProfile = "console";
        String endUserProfile = "endUser";

        Map<String, String> claimProperties1 = new HashMap<String, String>() {{
            put("SupportedByDefault", "true");
            put("ReadOnly", "true");
            put("Required", "false");
            put(buildAttributeProfileProperty(consoleProfile, ClaimConstants.SUPPORTED_BY_DEFAULT_PROPERTY), "false");
            put(buildAttributeProfileProperty(consoleProfile, ClaimConstants.REQUIRED_PROPERTY), "false");
            put(buildAttributeProfileProperty(endUserProfile, ClaimConstants.REQUIRED_PROPERTY), "true");
            put(buildAttributeProfileProperty(endUserProfile, ClaimConstants.READ_ONLY_PROPERTY), "false");
        }};

        Map<String, String> claimProperties2 = new HashMap<String, String>() {{
            put("SupportedByDefault", "false");
            put("ReadOnly", "false");
            put("Required", "false");
            put(buildAttributeProfileProperty(consoleProfile, ClaimConstants.SUPPORTED_BY_DEFAULT_PROPERTY), "true");
            put(buildAttributeProfileProperty(consoleProfile, ClaimConstants.READ_ONLY_PROPERTY), "true");
            put(buildAttributeProfileProperty(endUserProfile, ClaimConstants.REQUIRED_PROPERTY), "true");
            put(buildAttributeProfileProperty(endUserProfile, ClaimConstants.DISPLAY_NAME_PROPERTY), "invalid");
        }};

        List<LocalClaim> localClaimList = new ArrayList<LocalClaim>() {{
            add(new LocalClaim(EMAIL_ADDRESS_LOCAL_CLAIM, null, claimProperties1));
            add(new LocalClaim(GIVEN_NAME_LOCAL_CLAIM, null, claimProperties2));
        }};

        List<ExternalClaim> externalClaimList = new ArrayList<ExternalClaim>() {{
            add(new ExternalClaim(claimDialectUri, claimDialectUri + ":emails", EMAIL_ADDRESS_LOCAL_CLAIM));
            add(new ExternalClaim(claimDialectUri, claimDialectUri + ":name.givenName", GIVEN_NAME_LOCAL_CLAIM));
        }};

        when(mockClaimMetadataManagementService.getExternalClaims(SCIMCommonConstants.SCIM_USER_CLAIM_DIALECT,
                MultitenantConstants.SUPER_TENANT_DOMAIN_NAME)).thenReturn(externalClaimList);
        when(mockClaimMetadataManagementService.getLocalClaims(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME))
                .thenReturn(localClaimList);
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);

        List<Attribute> userAttributes = scimUserManager.getUserSchema();
        
        assertEquals(userAttributes.size(), 2);

        // Emails - Simple attribute.
        assertEquals(userAttributes.get(0).getName(), "emails");
        assertTrue(userAttributes.get(0).getAttributeJSONProperties().containsKey(ATTRIBUTE_PROFILES_PROPERTY));

        JSONObject profiles1 = userAttributes.get(0).getAttributeJSONProperties().get(ATTRIBUTE_PROFILES_PROPERTY);
        assertTrue(profiles1.has(consoleProfile));
        assertTrue(profiles1.has(endUserProfile));
        assertTrue(((JSONObject) profiles1.get(consoleProfile)).has(SUPPORTED_BY_DEFAULT_PROPERTY));
        assertTrue(((JSONObject) profiles1.get(consoleProfile)).has(SCIMConfigConstants.REQUIRED));
        assertTrue(((JSONObject) profiles1.get(endUserProfile)).has(SCIMConfigConstants.REQUIRED));
        assertTrue(((JSONObject) profiles1.get(endUserProfile)).has(SCIMConfigConstants.MUTABILITY));

        // Given name - Complex attribute.
        assertEquals(userAttributes.get(1).getName(), "name");
        assertFalse(userAttributes.get(1).getAttributeProperties().containsKey(ATTRIBUTE_PROFILES_PROPERTY));
        assertTrue(userAttributes.get(1).getSubAttribute("givenName").getAttributeJSONProperties()
                .containsKey(ATTRIBUTE_PROFILES_PROPERTY));

        JSONObject profiles2 = userAttributes.get(1).getSubAttribute("givenName").getAttributeJSONProperties()
                .get(ATTRIBUTE_PROFILES_PROPERTY);
        assertTrue(profiles2.has(consoleProfile));
        assertTrue(profiles2.has(endUserProfile));
        assertTrue(((JSONObject) profiles2.get(consoleProfile)).has(SUPPORTED_BY_DEFAULT_PROPERTY));
        assertTrue(((JSONObject) profiles2.get(consoleProfile)).has(SCIMConfigConstants.MUTABILITY));
        assertTrue(((JSONObject) profiles2.get(endUserProfile)).has(SCIMConfigConstants.REQUIRED));
        assertTrue(((JSONObject) profiles2.get(endUserProfile)).has(SCIMConfigConstants.REQUIRED));
        assertFalse(((JSONObject) profiles2.get(endUserProfile)).has(ClaimConstants.DISPLAY_NAME_PROPERTY));
    }

    private String buildAttributeProfileProperty(String profileName, String property) {

        return ClaimConstants.PROFILES_CLAIM_PROPERTY_PREFIX + profileName + "." + property;
    }

    @Test(dataProvider = "groupPermission")
    public void testGetGroupPermissions(String roleName, String[] permission, Object expected) throws Exception {

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        when(SCIMCommonComponentHolder.getRolePermissionManagementService())
                .thenReturn(mockedRolePermissionManagementService);
        when(mockedRolePermissionManagementService.getRolePermissions(eq(roleName), anyInt())).thenReturn(permission);
        String[] actual = scimUserManager.getGroupPermissions(roleName);
        assertEquals(actual, expected);
    }

    @DataProvider(name = "groupPermission")
    public Object[][] groupPermission() throws Exception {

        String[] permission1 = new String[]{};
        String[] permission2 = new String[]{"/permission/admin/login"};
        return new Object[][]{
                {null, permission1, permission1},
                {"roleName", permission2, permission2}
        };
    }

    @DataProvider(name = "getUserConfigurations")
    public Object[][] getUserConfigurations() {

        String username = "user";
        String domainQualifiedUserName = "domainQualifiedUserName";
        String userId = "b53fe2f0-054d-43b5-a8f7-50043adb2198";
        String roles = "Internal/admin,Internal/everyone";
        String emailAddress = "admin@wso2.com";
        String lastName = "Administrator";
        String groups = "admin";
        String addressHome = "No:10, Temple Road, Colombo 04, Sri Lanka";
        String addressWork = "20, Palm Grove, Colombo 3, Sri Lanka";
        String address = "20, Palm Grove, Colombo 3, Sri Lanka";

        Map<String, String> userClaimValues1 = new HashMap<>();
        userClaimValues1.put(USERNAME_LOCAL_CLAIM , username);
        userClaimValues1.put(USERID_LOCAL_CLAIM, userId);
        userClaimValues1.put(EMAIL_ADDRESS_LOCAL_CLAIM , emailAddress);
        userClaimValues1.put(LASTNAME_LOCAL_CLAIM , lastName);
        userClaimValues1.put(ROLES_LOCAL_CLAIM , roles);
        userClaimValues1.put(GROUPS_LOCAL_CLAIM , groups);
        userClaimValues1.put(ADDRESS_LOCALITY_LOCAL_CLAIM , addressHome);
        userClaimValues1.put(ADDRESS_REGION_LOCAL_CLAIM , addressWork);

        Map<String, String> userClaimValues2 = new HashMap<>();
        userClaimValues2.put(USERNAME_LOCAL_CLAIM , username);
        userClaimValues2.put(USERID_LOCAL_CLAIM, userId);
        userClaimValues2.put(EMAIL_ADDRESS_LOCAL_CLAIM , emailAddress);
        userClaimValues2.put(LASTNAME_LOCAL_CLAIM , lastName);
        userClaimValues2.put(ADDRESS_LOCALITY_LOCAL_CLAIM , addressHome);
        userClaimValues2.put(ADDRESS_REGION_LOCAL_CLAIM , addressWork);
        userClaimValues2.put(ADDRESS_LOCAL_CLAIM , address);

        return new Object[][]{
                {true, userClaimValues1, true, true, "true", 8, 2, 1, "PRIMARY/" + username},
                {true, userClaimValues1, true, true, "false", 8, 2, 1, "PRIMARY/" + domainQualifiedUserName},
                {true, userClaimValues1, true, false, "true", 8, 2, 1, username},
                {true, userClaimValues1, true, false, "false", 8, 2, 1, domainQualifiedUserName},
                {false, userClaimValues2, true, true, "false", 8, 2, 1, "PRIMARY/" + domainQualifiedUserName},
                {false, userClaimValues2, true, false, "false", 8, 2, 1, domainQualifiedUserName},
                {false, userClaimValues2, false, true, "false", 7, 0, 2, "PRIMARY/" + domainQualifiedUserName},
                {false, userClaimValues2, false, false, "false", 7, 0, 2, domainQualifiedUserName},
        };
    }

    @Test(dataProvider = "getUserConfigurations")
    public void testGetUser(Boolean isGroupsVsRolesSeparationImprovementsEnabled, Map<String, String> userClaimValues,
                            Boolean isRoleAndGroupSeparationEnabled,
                            Boolean mandateDomainForUsernamesAndGroupNamesInResponse, String enableLoginIdentifiers,
                            int expectedNoOfAttributes, int expectedNoOfRoles, int expectedNoOfGroups,
                            String expectedUserName) throws Exception {

        String userId = "b53fe2f0-054d-43b5-a8f7-50043adb2198";
        String username = "user";
        String domainQualifiedUserName = "domainQualifiedUserName";
        String claimSeparator = ",";
        String userStoreDomainName = "PRIMARY";
        Map<String, Boolean> requiredAttributes = new HashMap<>();
        requiredAttributes.put(SCIMConstants.CommonSchemaConstants.ID_URI, true);
        requiredAttributes.put(SCIMConstants.UserSchemaConstants.GROUP_URI, true);
        requiredAttributes.put(SCIMConstants.UserSchemaConstants.EMAILS_URI, true);
        requiredAttributes.put(SCIMConstants.UserSchemaConstants.USER_NAME_URI, true);
        requiredAttributes.put(SCIMConstants.UserSchemaConstants.FAMILY_NAME_URI, true);
        requiredAttributes.put(SCIMConstants.UserSchemaConstants.ROLES_URI + "." + SCIMConstants.DEFAULT, true);
        requiredAttributes.put(SCIMConstants.UserSchemaConstants.LOCALITY_URI, true);
        requiredAttributes.put(SCIMConstants.UserSchemaConstants.REGION_URI, true);
        requiredAttributes.put(SCIMConstants.UserSchemaConstants.ADDRESSES_URI, true);

        Map<String, String> scimToLocalClaimsMap = new HashMap<>();
        scimToLocalClaimsMap.put(SCIMConstants.CommonSchemaConstants.ID_URI, USERID_LOCAL_CLAIM);
        scimToLocalClaimsMap.put(SCIMConstants.UserSchemaConstants.GROUP_URI, GROUPS_LOCAL_CLAIM);
        scimToLocalClaimsMap.put(SCIMConstants.UserSchemaConstants.EMAILS_URI, EMAIL_ADDRESS_LOCAL_CLAIM);
        scimToLocalClaimsMap.put(SCIMConstants.UserSchemaConstants.USER_NAME_URI, USERNAME_LOCAL_CLAIM);
        scimToLocalClaimsMap.put(SCIMConstants.UserSchemaConstants.FAMILY_NAME_URI, LASTNAME_LOCAL_CLAIM);
        scimToLocalClaimsMap.put(SCIMConstants.UserSchemaConstants.ADDRESSES_URI, ADDRESS_LOCAL_CLAIM);
        scimToLocalClaimsMap.put
                (SCIMConstants.UserSchemaConstants.ROLES_URI + "." + SCIMConstants.DEFAULT, ROLES_LOCAL_CLAIM);
        scimToLocalClaimsMap.put(USER_SCHEMA_ADDRESS_HOME, ADDRESS_LOCALITY_LOCAL_CLAIM);
        scimToLocalClaimsMap.put(USER_SCHEMA_ADDRESS_WORK, ADDRESS_REGION_LOCAL_CLAIM);

        HashSet<String> scimRoles = new HashSet<>();
        scimRoles.add("role1");
        scimRoles.add("role2");

        ArrayList<String> groupsList = new ArrayList<>();
        groupsList.add("Internal/admin");
        groupsList.add("Internal/everyone");
        groupsList.add("admin");

        ArrayList<String> rolesList = new ArrayList<>();
        rolesList.add("Internal/admin");
        rolesList.add("Internal/everyone");

        Group group1 = new Group();
        group1.setDisplayName("admin");
        group1.setId("Group 1");

        Group group2 = new Group();
        group2.setDisplayName("PRIMARY/admin");
        group2.setId("Group 2");

        Group group3 = new Group();
        group3.setDisplayName("Internal/admin");
        group3.setId("Role 1");

        Group group4 = new Group();
        group4.setDisplayName("Internal/everyone");
        group4.setId("Role 2");

        Map<String, Group> groupsMap = new HashMap<>();
        groupsMap.put("admin", group1);
        groupsMap.put("PRIMARY/admin", group2);
        groupsMap.put("Internal/admin", group3);
        groupsMap.put("Internal/everyone", group4);

        when(SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimsMap);
        when(SCIMCommonUtils.convertLocalToSCIMDialect(anyMap(), anyMap())).thenCallRealMethod();
        when(SCIMCommonUtils.mandateDomainForUsernamesAndGroupNamesInResponse()).
                thenReturn(mandateDomainForUsernamesAndGroupNamesInResponse);
        when(SCIMCommonUtils.prependDomain(anyString())).thenCallRealMethod();
        when(SCIMCommonUtils.isHybridRole(anyString())).thenCallRealMethod();

        CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME = true;
        CommonTestUtils.initPrivilegedCarbonContext();

        org.wso2.carbon.user.core.common.User user = mock(org.wso2.carbon.user.core.common.User.class);
        when(user.getUserStoreDomain()).thenReturn(userStoreDomainName);
        when(user.getUsername()).thenReturn((username));
        when(user.getDomainQualifiedUsername()).thenReturn(domainQualifiedUserName);
        when(user.getUserID()).thenReturn((userId));

        when(mockedUserStoreManager.getUserWithID(anyString(), nullable(String[].class), anyString())).thenReturn(user);
        when(mockedUserStoreManager.getTenantId()).thenReturn(1234567);
        when(mockedUserStoreManager.getUserClaimValuesWithID(anyString(), any(), nullable(String.class)))
                .thenReturn(userClaimValues);
        when(mockedUserStoreManager.isRoleAndGroupSeparationEnabled()).thenReturn(isRoleAndGroupSeparationEnabled);
        when(mockedUserStoreManager.getRoleListOfUserWithID(anyString())).thenReturn(groupsList);
        when(mockedUserStoreManager.getHybridRoleListOfUser(anyString(), anyString())).thenReturn(rolesList);
        when(mockedUserStoreManager.getRealmConfiguration()).thenReturn(mockedRealmConfig);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString())).thenReturn(secondaryUserStoreManager);

        for (String group : groupsList) {
            when(mockedUserStoreManager.getGroupByGroupName(group, null)).
                    thenReturn(buildUserCoreGroupResponse(group, "123456", "dummyDomain"));
        }
        when(secondaryUserStoreManager.isSCIMEnabled()).thenReturn(true);
        when(secondaryUserStoreManager.getRealmConfiguration()).thenReturn(mockedRealmConfig);
        when(mockedRealmConfig.getUserStoreProperty(anyString())).thenReturn(claimSeparator);
        when(mockedRealmConfig.isPrimary()).thenReturn(true);
        when(mockedRealmConfig.getEveryOneRoleName()).thenReturn("Internal/everyone");

        doNothing().when(mockedGroupDAO).addSCIMGroupAttributesToSCIMDisabledHybridRoles(anyInt(), any());

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);

        when(IdentityUtil.isGroupsVsRolesSeparationImprovementsEnabled())
                .thenReturn(isGroupsVsRolesSeparationImprovementsEnabled);
        when(IdentityUtil.getProperty(SCIMCommonConstants.PRIMARY_LOGIN_IDENTIFIER_CLAIM))
                .thenReturn(USERNAME_LOCAL_CLAIM);
        when(IdentityUtil.getProperty(SCIMCommonConstants.ENABLE_LOGIN_IDENTIFIERS)).thenReturn(enableLoginIdentifiers);
        when(IdentityUtil.extractDomainFromName(anyString())).thenReturn("Internal");

        when(mockedSCIMGroupHandler.listSCIMRoles()).thenReturn(scimRoles);
        when(mockedSCIMGroupHandler.getGroupWithAttributes(any(Group.class), anyString()))
                .thenAnswer(new Answer<Group>() {
            public Group answer(InvocationOnMock invocation) throws Throwable {
                Object[] args = invocation.getArguments();
                String groupName = (String) args[1];
                return groupsMap.get(groupName);
            }
        });

        try (MockedConstruction<SCIMGroupHandler> mocked = mockConstruction(SCIMGroupHandler.class,
                (mock, context) -> {
                    when(mock.getGroupWithAttributes(any(),any())).thenReturn(group1);
                })) {
            when(IdentityTenantUtil.getTenantId("carbon.super")).thenReturn(-1234);
            User scimUser = scimUserManager.getUser(userId, requiredAttributes);
            assertEquals(scimUser.getAttributeList().size(), expectedNoOfAttributes);
            // Check whether the added multi valued attributes for the addresses attribute are contained.
            assertEquals(
                    ((MultiValuedAttribute) scimUser.getAttribute("addresses")).getAttributeValues().size(), 2);
            assertEquals(scimUser.getUserName(), expectedUserName);
            assertEquals(scimUser.getGroups().size(), expectedNoOfGroups);
            assertEquals(scimUser.getRoles().size(), expectedNoOfRoles);
        }
    }

    @DataProvider(name = "exceptionHandlingConfigurations")
    public Object[][] exceptionHandlingConfigurations() {

        return new Object[][]{
                {true},
                {false}
        };
    }

    @Test(expectedExceptions = AbstractCharonException.class, dataProvider = "exceptionHandlingConfigurations")
    public void testGetUserWithInvalidUserID(Boolean isNotifyUserstoreStatusEnabled) throws Exception {

        String userId = "12345";
        Map<String, Boolean> requiredAttributes = new HashMap<>();
        Map<String, String> scimToLocalClaimsMap = new HashMap<>();
        scimToLocalClaimsMap.put(SCIMConstants.CommonSchemaConstants.ID_URI, USERID_LOCAL_CLAIM);

        when(SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimsMap);
        when(SCIMCommonUtils.isNotifyUserstoreStatusEnabled()).thenReturn(isNotifyUserstoreStatusEnabled);
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        UserStoreException e = new UserStoreException("30007 - UserNotFound: User 12345 does not exist in: PRIMARY");
        when(mockedUserStoreManager.getUserWithID(anyString(), any(), anyString())).thenThrow(e);
        List<SCIMUserStoreErrorResolver> scimUserStoreErrorResolvers = new ArrayList<>();
        SCIMUserStoreErrorResolver scimUserStoreErrorResolver = new DefaultSCIMUserStoreErrorResolver();
        scimUserStoreErrorResolvers.add(scimUserStoreErrorResolver);
        when(SCIMCommonComponentHolder.getScimUserStoreErrorResolverList()).thenReturn(scimUserStoreErrorResolvers);
        scimUserManager.getUser(userId, requiredAttributes);
        // This method is for testing of throwing CharonException, hence no assertion.
    }

    @Test(expectedExceptions = CharonException.class)
    public void testGetUserWhenSCIMisDisabled() throws Exception {

        String userId = "12345";
        String userStoreDomainName = "PRIMARY";
        Map<String, Boolean> requiredAttributes = new HashMap<>();
        Map<String, String> scimToLocalClaimsMap = new HashMap<>();
        scimToLocalClaimsMap.put(SCIMConstants.CommonSchemaConstants.ID_URI, USERID_LOCAL_CLAIM);

        when(SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimsMap);
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        org.wso2.carbon.user.core.common.User user = mock(org.wso2.carbon.user.core.common.User.class);
        when(mockedUserStoreManager.getUserWithID(anyString(), any(), anyString())).thenReturn(user);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString())).thenReturn(secondaryUserStoreManager);
        when(secondaryUserStoreManager.isSCIMEnabled()).thenReturn(false);
        when(user.getUserStoreDomain()).thenReturn(userStoreDomainName);
        scimUserManager.getUser(userId, requiredAttributes);
        // This method is for testing of throwing CharonException, hence no assertion.
    }

    @Test
    public void testListUsersWithPost() throws Exception {

        SearchRequest searchRequest = new SearchRequest();
        UsersGetResponse usersGetResponse = new UsersGetResponse(0, Collections.emptyList());
        Map<String, Boolean> requiredAttributes = new HashMap<>();
        SCIMUserManager scimUserManager = spy(new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME));
        doReturn(usersGetResponse).when(scimUserManager)
                .listUsersWithGET(any(), any(), any(), nullable(String.class), nullable(String.class), nullable(String.class), anyMap());
        when(SCIMCommonComponentHolder.getConfigurationManager()).thenReturn(mockedConfigurationManager);
        Resource resource = getResource();
        when(mockedConfigurationManager.getResourceByTenantId( anyInt(), anyString(),
                anyString() )).thenReturn(resource);
        UsersGetResponse users = scimUserManager.listUsersWithPost(searchRequest, requiredAttributes);
        assertEquals(users, usersGetResponse);
    }

    @Test(expectedExceptions = BadRequestException.class)
    public void testListUsersWithPostWithInvalidDomainName() throws Exception {

        SearchRequest searchRequest = new SearchRequest();
        searchRequest.setDomainName("invalid_domain_name");
        Map<String, Boolean> requiredAttributes = new HashMap<>();
        SCIMUserManager scimUserManager = spy(new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME));
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString())).thenReturn(null);
        when(SCIMCommonComponentHolder.getConfigurationManager()).thenReturn(mockedConfigurationManager);
        Resource resource = getResource();
        when(mockedConfigurationManager.getResourceByTenantId( anyInt(), anyString(),
                anyString() )).thenReturn(resource);
        scimUserManager.listUsersWithPost(searchRequest, requiredAttributes);
    }

    @Test(expectedExceptions = BadRequestException.class)
    public void testListUsersWithGETWithInvalidDomainName() throws Exception {

        SearchRequest searchRequest = new SearchRequest();
        searchRequest.setDomainName("invalid_domain_name");
        SCIMUserManager scimUserManager = spy(new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME));
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString())).thenReturn(null);
        scimUserManager.listUsersWithGET(null, null, null, null, null,
                searchRequest.getDomainName(), null);
    }

    @Test(expectedExceptions = NotFoundException.class)
    public void testDeleteUserWithInvalidUserId() throws Exception {

        String userId = "12345";
        Map<String, String> scimToLocalClaimsMap = new HashMap<>();
        scimToLocalClaimsMap.put(SCIMConstants.CommonSchemaConstants.ID_URI, "userIdURI");
        List<org.wso2.carbon.user.core.common.User> coreUsers = new ArrayList<>();

        when(SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimsMap);
        when(mockedUserStoreManager.getUserListWithID(anyString(), anyString(), anyString())).thenReturn(coreUsers);
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(null);
        scimUserManager.deleteUser(userId);
        // This method is for testing of throwing NotFoundException, hence no assertion.
    }

    @Test(expectedExceptions = CharonException.class)
    public void testDeleteUserWhenSCIMisDisabled() throws Exception {

        String userId  = "12345";
        Map<String, String> scimToLocalClaimsMap = new HashMap<>();
        scimToLocalClaimsMap.put(SCIMConstants.CommonSchemaConstants.ID_URI, "userIdURI");
        org.wso2.carbon.user.core.common.User coreUser = new org.wso2.carbon.user.core.common.User();
        coreUser.setUserID(userId);
        coreUser.setUsername("coreUser");
        coreUser.setUserStoreDomain("DomainName");

        when(SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimsMap);
        when(mockedUserStoreManager.getUserWithID(anyString(), any(), anyString())).thenReturn(coreUser);
        when(mockedUserStoreManager.getSecondaryUserStoreManager("DomainName")).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(false);
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(null);
        scimUserManager.deleteUser(userId);
        // This method is for testing of throwing CharonException, hence no assertion.
    }
    @Test(expectedExceptions = CharonException.class)
    public void testDeleteUserWithUserStoreDomainMismatch() throws Exception {

        String userId = "12345";
        Map<String, String> scimToLocalClaimsMap = new HashMap<>();
        scimToLocalClaimsMap.put(SCIMConstants.CommonSchemaConstants.ID_URI, "userIdURI");
        org.wso2.carbon.user.core.common.User coreUser = new org.wso2.carbon.user.core.common.User();
        coreUser.setUserID(userId);
        coreUser.setUsername("coreUser");
        coreUser.setUserStoreDomain("PRIMARY");

        when(SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimsMap);
        when(mockedUserStoreManager.getUserWithID(anyString(), any(), anyString())).thenReturn(coreUser);
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        InboundProvisioningConfig inboundProvisioningConfig = new InboundProvisioningConfig();
        inboundProvisioningConfig.setProvisioningUserStore("SECONDARY");
        ServiceProvider serviceProvider = new ServiceProvider();
        serviceProvider.setInboundProvisioningConfig(inboundProvisioningConfig);
        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(serviceProvider);
        scimUserManager.deleteUser(userId);
        // This method is for testing of throwing CharonException, hence no assertion.
    }

    @Test(dataProvider = "provideUserDeleteWorkflowValidationErrorMessages")
    public void testDeleteUserWithWorkflowErrors(String errorMessage, String errorCode, String scimType)
            throws NotFoundException, CharonException, UserStoreException,
            IdentityApplicationManagementException, ForbiddenException {

        String userId = "12345";
        Map<String, String> scimToLocalClaimsMap = new HashMap<>();
        scimToLocalClaimsMap.put(SCIMConstants.CommonSchemaConstants.ID_URI, "userIdURI");
        org.wso2.carbon.user.core.common.User coreUser = new org.wso2.carbon.user.core.common.User();
        coreUser.setUserID(userId);
        coreUser.setUsername("coreUser");
        coreUser.setUserStoreDomain("PRIMARY");

        when(SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimsMap);
        when(mockedUserStoreManager.getUserWithID(anyString(), any(), anyString())).thenReturn(coreUser);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString()))
                .thenReturn(secondaryUserStoreManager);
        when(secondaryUserStoreManager.isSCIMEnabled()).thenReturn(true);
        ServiceProvider serviceProvider = new ServiceProvider();
        InboundProvisioningConfig inboundProvisioningConfig = new InboundProvisioningConfig();
        inboundProvisioningConfig.setProvisioningUserStore("PRIMARY");
        serviceProvider.setInboundProvisioningConfig(inboundProvisioningConfig);
        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(serviceProvider);
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        doThrow(new UserStoreException(errorMessage, errorCode))
                .when(mockedUserStoreManager).deleteUserWithID(coreUser.getUserID());
        try {
            scimUserManager.deleteUser(userId);
        } catch (BadRequestException e) {
            assertEquals(e.getScimType(), scimType);
            assertEquals(e.getDetail(), errorMessage);
        }
    }

    @DataProvider
    public Object[][] provideUserDeleteWorkflowValidationErrorMessages() {

        return new Object[][]{
                {ERROR_CODE_USER_WF_ALREADY_EXISTS.getMessage(),
                        ERROR_CODE_USER_WF_ALREADY_EXISTS.getCode(), ResponseCodeConstants.INVALID_VALUE},
                {ERROR_CODE_USER_WF_USER_NOT_FOUND.getMessage(),
                        ERROR_CODE_USER_WF_USER_NOT_FOUND.getCode(), ResponseCodeConstants.INVALID_VALUE}
        };
    }

    @Test(expectedExceptions = BadRequestException.class)
    public void testCreateUserWithInvalidUserStoreName() throws Exception {

        User user = new User();
        user.setUserName("testUser");

        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString()))
                .thenReturn(null);
        InboundProvisioningConfig inboundProvisioningConfig = new InboundProvisioningConfig();
        inboundProvisioningConfig.setProvisioningUserStore("DomainName");
        ServiceProvider serviceProvider = new ServiceProvider();
        serviceProvider.setInboundProvisioningConfig(inboundProvisioningConfig);
        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(serviceProvider);
        when(mockedUserStoreManager.isExistingUser(nullable(String.class)))
                .thenThrow(new UserStoreException(new UserStoreClientException("TestException")));
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);

        IdentityEventService mockService = mock(IdentityEventService.class);

        scimCommonComponentHolder.when(SCIMCommonComponentHolder::getIdentityEventService).thenReturn(mockService);
        scimUserManager.createUser(user, null);
        // This method is for testing of throwing BadRequestException, hence no assertion.

    }

    @DataProvider
    public static Object[][] dataProviderCreateUserWithInvalidPermission() {

        Map<String, String> operationScopeMap = new HashMap<>();
        operationScopeMap.put("createUser", "scope1");
        operationScopeMap.put("deleteUser", "scope2");

        return new Object[][]{
                {true, operationScopeMap, Collections.emptyList()},
                {true, operationScopeMap, Collections.singletonList("scope2")}
        };
    }

    @Test(expectedExceptions = ForbiddenException.class, dataProvider = "dataProviderCreateUserWithInvalidPermission")
    public void testCreateUserWithInvalidPermission(boolean isValidationRequired,
                                                    Map<String, String> operationScopeMap,
                                                    List<String> validatedScopes) throws Exception {

        OperationScopeValidationContext operationScopeValidationContext =
                new OperationScopeValidationContext();
        operationScopeValidationContext.setValidationRequired(isValidationRequired);
        operationScopeValidationContext.setOperationScopeSet(new OperationScopeSet());
        operationScopeValidationContext.getOperationScopeSet().setOperationScopeMap(operationScopeMap);
        operationScopeValidationContext.setValidatedScopes(validatedScopes);
        PrivilegedCarbonContext.getThreadLocalCarbonContext().setOperationScopeValidationContext(
                operationScopeValidationContext);

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        scimUserManager.createUser(null, null);
    }

    @Test(expectedExceptions = AbstractCharonException.class)
    public void testCreateUserWhenSCIMisDisabled() throws Exception {

        User user = new User();
        user.setUserName("testUser");

        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString()))
                .thenReturn(secondaryUserStoreManager);
        when(secondaryUserStoreManager.isSCIMEnabled()).thenReturn(false);

        InboundProvisioningConfig inboundProvisioningConfig = new InboundProvisioningConfig();
        inboundProvisioningConfig.setProvisioningUserStore("DomainName");
        ServiceProvider serviceProvider = new ServiceProvider();
        serviceProvider.setInboundProvisioningConfig(inboundProvisioningConfig);
        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(serviceProvider);
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        doThrow(new NotImplementedException()).when(mockedUser).setSchemas(Mockito.any(UserManager.class));
        mockedUser.setSchemas(mock(UserManager.class));
        scimUserManager.createUser(user, null);
        // This method is for testing of throwing CharonException, hence no assertion.
    }

    @DataProvider(name = "createUserConfigurations")
    public Object[][] createUserConfigurations() {

        return new Object[][]{
                {"false"},
                {"true"}
        };
    }

    @Test(expectedExceptions = ConflictException.class, dataProvider = "createUserConfigurations")
    public void testCreateUserWithExistingUserName(String isLoginIdentifiersEnabled) throws Exception {

        User user = new User();
        user.setId("12345");
        user.setUserName("DomainName/testUser1");
        String[] existingUserList = {"user1", "user2"};

        when(IdentityUtil.getProperty(SCIMCommonConstants.PRIMARY_LOGIN_IDENTIFIER_CLAIM))
                .thenReturn("primaryLoginIdentifierClaim");
        when(IdentityUtil.getProperty(SCIMCommonConstants.ENABLE_LOGIN_IDENTIFIERS))
                .thenReturn(isLoginIdentifiersEnabled);
        when(IdentityUtil.extractDomainFromName(anyString())).thenCallRealMethod();

        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(null);

        when(mockedUserStoreManager.isExistingUserWithID(anyString())).thenReturn(true);
        when(mockedUserStoreManager.isExistingUser(anyString())).thenReturn(true);
        when(mockedUserStoreManager.getUserList(anyString(), anyString(), nullable(String.class))).thenReturn(existingUserList);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString()))
                .thenReturn(secondaryUserStoreManager);
        when(secondaryUserStoreManager.isSCIMEnabled()).thenReturn(true);
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        scimUserManager.createUser(user, null);
        // This method is for testing of throwing ConflictException, hence no assertion.
    }

    @Test(expectedExceptions = BadRequestException.class)
    public void testCreateUserWithConflictingLoginIdentifier() throws Exception {

        User user = new User();
        user.setId("12345");
        user.replaceDisplayName("displayName");
        user.setUserName("DomainName/testUser");
        Map<String, String> scimToLocalClaimMappings = new HashMap<>();
        scimToLocalClaimMappings.put(SCIMConstants.UserSchemaConstants.DISPLAY_NAME_URI, DISPLAY_NAME_LOCAL_CLAIM);

        when(IdentityUtil.getProperty(SCIMCommonConstants.PRIMARY_LOGIN_IDENTIFIER_CLAIM))
                .thenReturn(DISPLAY_NAME_LOCAL_CLAIM);
        when(IdentityUtil.getProperty(SCIMCommonConstants.ENABLE_LOGIN_IDENTIFIERS)).thenReturn("true");
        when(IdentityUtil.extractDomainFromName(anyString())).thenCallRealMethod();

        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(null);

        when(SCIMCommonUtils.convertSCIMtoLocalDialect(anyMap())).thenCallRealMethod();
        when(SCIMCommonUtils.convertSCIMtoLocalDialect(anyMap(), any())).thenCallRealMethod();
        when(SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimMappings);

        mockedUserStoreManager = mock(AbstractUserStoreManager.class);
        when(mockedUserStoreManager.getUserList(anyString(), anyString(), anyString())).thenReturn(null);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString()))
                .thenReturn(secondaryUserStoreManager);
        when(secondaryUserStoreManager.isSCIMEnabled()).thenReturn(true);
        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        scimUserManager.createUser(user, null);
        // This method is for testing of throwing BadRequestException, hence no assertion.
    }

    @Test(dataProvider = "syncedUserAttributesData")
    public void testGetSyncedUserAttributes(Map<String, String> scimToLocalMappings,
                                            Map<String, String> expectedSyncedAttributes,
                                            boolean shouldThrowException) throws CharonException {

        SCIMUserManager userManager = new SCIMUserManager(mockedUserStoreManager, mockClaimMetadataManagementService,
                MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        if (shouldThrowException) {
            scimCommonUtils.when(SCIMCommonUtils::getSCIMtoLocalMappings)
                    .thenThrow(new org.wso2.carbon.user.core.UserStoreException("Database error"));
            Assert.expectThrows(CharonException.class, userManager::getSyncedUserAttributes);
        } else {
            scimCommonUtils.when(SCIMCommonUtils::getSCIMtoLocalMappings).thenReturn(scimToLocalMappings);
            Map<String, String> actualSyncedAttributes = userManager.getSyncedUserAttributes();
            Assert.assertEquals(actualSyncedAttributes, expectedSyncedAttributes);
        }
    }

    @Test
    public void testUpdateUserClaimsWithNoChanges() throws Exception {

        SCIMUserManager scimUserManager = spy(new SCIMUserManager(
            mockedUserStoreManager,
            mockClaimMetadataManagementService,
            MultitenantConstants.SUPER_TENANT_DOMAIN_NAME
        ));

        User user = mock(User.class);
        when(user.getId()).thenReturn("foo");
        Map<String, String> oldClaims =
                new HashMap<>(Collections.singletonMap("claim1", "value1"));
        Map<String, String> newClaims =
                new HashMap<>(Collections.singletonMap("claim1", "value1"));
        Map<String, String> multiValuedClaims = Collections.emptyMap();

        Field preUpdateField = SCIMUserManager.class.getDeclaredField("preUpdateProfileActionExecutor");
        preUpdateField.setAccessible(true);
        PreUpdateProfileActionExecutor executorMock = mock(PreUpdateProfileActionExecutor.class);
        preUpdateField.set(scimUserManager, executorMock);

        doNothing().when(executorMock).execute(any(User.class), anyMap(), anyMap());

        Field carbonUMField = SCIMUserManager.class.getDeclaredField("carbonUM");
        carbonUMField.setAccessible(true);
        carbonUMField.set(scimUserManager, mockedUserStoreManager);

        doNothing().when(mockedUserStoreManager)
            .setUserClaimValuesWithID(anyString(), anyMap(), isNull());

        Method m = SCIMUserManager.class.getDeclaredMethod(
            "updateUserClaims",
            User.class, Map.class, Map.class, Map.class
        );
        m.setAccessible(true);
        m.invoke(scimUserManager, user, oldClaims, newClaims, multiValuedClaims);

        verify(mockedUserStoreManager, never())
            .deleteUserClaimValueWithID(any(), any(), any());

        verify(mockedUserStoreManager, times(1))
            .setUserClaimValuesWithID(eq("foo"), anyMap(), isNull());
    }

    @Test
    public void testUpdateUserClaims_AddDeleteModifyClaims() throws Exception {

        SCIMUserManager scimUserManager = spy(new SCIMUserManager(
                mockedUserStoreManager,
                mockClaimMetadataManagementService,
                MultitenantConstants.SUPER_TENANT_DOMAIN_NAME
        ));
        User user = mock(User.class);
        when(user.getId()).thenReturn("foo");

        Map<String, String> oldClaims = new HashMap<>();
        Map<String, String> newClaims = new HashMap<>();
        Map<String, String> multiValuedClaims = new HashMap<>();

        oldClaims.put("claim1", "value1");
        oldClaims.put("claim2", "value2");
        newClaims.put("claim1", "value1-modified");
        newClaims.put("claim3", "value3");

        Field preUpdateField = SCIMUserManager.class.getDeclaredField("preUpdateProfileActionExecutor");
        preUpdateField.setAccessible(true);
        PreUpdateProfileActionExecutor executorMock = mock(PreUpdateProfileActionExecutor.class);
        preUpdateField.set(scimUserManager, executorMock);

        doNothing().when(executorMock).execute(any(User.class), anyMap(), anyMap());

        Field carbonUMField = SCIMUserManager.class.getDeclaredField("carbonUM");
        carbonUMField.setAccessible(true);
        carbonUMField.set(scimUserManager, mockedUserStoreManager);

        doNothing().when(mockedUserStoreManager).setUserClaimValuesWithID(any(), anyMap(), isNull());
        doNothing().when(mockedUserStoreManager).deleteUserClaimValueWithID(any(), any(), any());

        scimCommonComponentHolder.when(SCIMCommonComponentHolder::getClaimManagementService)
                .thenReturn(mockClaimMetadataManagementService);

        IdentityEventService mockService = mock(IdentityEventService.class);
        scimCommonComponentHolder.when(SCIMCommonComponentHolder::getIdentityEventService).thenReturn(mockService);

        try (MockedStatic<org.wso2.carbon.identity.application.authentication.framework.util.FrameworkUtils> fw =
                     mockStatic(org.wso2.carbon.identity.application.authentication.framework.util.FrameworkUtils.class)) {
            fw.when(FrameworkUtils::getMultiAttributeSeparator).thenReturn(",");

            Method m = SCIMUserManager.class.getDeclaredMethod(
                    "updateUserClaims",
                    User.class, Map.class, Map.class, Map.class
                                                              );
            m.setAccessible(true);
            m.invoke(scimUserManager, user, oldClaims, newClaims, multiValuedClaims);

            verify(mockedUserStoreManager).deleteUserClaimValueWithID(eq("foo"), eq("claim2"), isNull());
            verify(mockedUserStoreManager).setUserClaimValuesWithID(eq("foo"),
                    argThat(map -> map.containsKey("claim1") && map.containsKey("claim3")), isNull());
        }
    }

    @Test
    public void testUpdateUserClaims_MultiValuedClaims() throws Exception {

        SCIMUserManager scimUserManager = spy(new SCIMUserManager(
                mockedUserStoreManager,
                mockClaimMetadataManagementService,
                MultitenantConstants.SUPER_TENANT_DOMAIN_NAME
        ));
        User user = mock(User.class);
        when(user.getId()).thenReturn("foo");

        Map<String, String> oldClaims = new HashMap<>();
        Map<String, String> newClaims = new HashMap<>();
        Map<String, String> multiValuedClaims = new HashMap<>();

        multiValuedClaims.put("emails", "");
        oldClaims.put("emails", "a@wso2.com,b@wso2.com");
        newClaims.put("emails", "b@wso2.com,c@wso2.com");

        Field preUpdateField = SCIMUserManager.class.getDeclaredField("preUpdateProfileActionExecutor");
        preUpdateField.setAccessible(true);
        PreUpdateProfileActionExecutor executorMock = mock(PreUpdateProfileActionExecutor.class);
        preUpdateField.set(scimUserManager, executorMock);

        doNothing().when(executorMock).execute(any(User.class), anyMap(), anyMap());

        Field carbonUMField = SCIMUserManager.class.getDeclaredField("carbonUM");
        carbonUMField.setAccessible(true);
        carbonUMField.set(scimUserManager, mockedUserStoreManager);

        try (MockedStatic<org.wso2.carbon.identity.application.authentication.framework.util.FrameworkUtils> fw =
                     mockStatic(org.wso2.carbon.identity.application.authentication.framework.util.FrameworkUtils.class)) {
            fw.when(org.wso2.carbon.identity.application.authentication.framework.util.FrameworkUtils::getMultiAttributeSeparator)
                    .thenReturn(",");

            doNothing().when(mockedUserStoreManager).setUserClaimValuesWithID(any(), anyMap(), anyMap(), anyMap(), anyMap(), isNull());

            IdentityEventService mockService = mock(IdentityEventService.class);
            scimCommonComponentHolder.when(SCIMCommonComponentHolder::getIdentityEventService).thenReturn(mockService);

            Method m = SCIMUserManager.class.getDeclaredMethod(
                    "updateUserClaims", User.class, Map.class, Map.class, Map.class
            );
            m.setAccessible(true);
            m.invoke(scimUserManager, user, oldClaims, newClaims, multiValuedClaims);

            verify(mockedUserStoreManager).setUserClaimValuesWithID(
                    eq("foo"), anyMap(), anyMap(),
                    anyMap(), anyMap(), isNull()
            );
        }
    }

    @DataProvider(name = "syncedUserAttributesData")
    public Object[][] syncedUserAttributesData() {

        Map<String, String> scimToLocalMappings1 = new HashMap<>();
        scimToLocalMappings1.put("urn:scim:User:emails", "email");
        scimToLocalMappings1.put("urn:scim:User:workEmail", "email");
        scimToLocalMappings1.put("urn:scim:User:phone", "phoneNumber");
        scimToLocalMappings1.put("urn:scim:User:mobile", "phoneNumber");
        scimToLocalMappings1.put("urn:scim:User:username", "username");

        Map<String, String> expectedSyncedAttributes1 = new HashMap<>();
        expectedSyncedAttributes1.put("urn:scim:User:emails", "urn:scim:User:workEmail");
        expectedSyncedAttributes1.put("urn:scim:User:workEmail", "urn:scim:User:emails");
        expectedSyncedAttributes1.put("urn:scim:User:phone", "urn:scim:User:mobile");
        expectedSyncedAttributes1.put("urn:scim:User:mobile", "urn:scim:User:phone");

        Map<String, String> scimToLocalMappings2 = new HashMap<>();
        scimToLocalMappings2.put("urn:scim:User:emails", "email");
        scimToLocalMappings2.put("urn:scim:User:phone", "phoneNumber");
        scimToLocalMappings2.put("urn:scim:User:username", "username");

        Map<String, String> expectedSyncedAttributes2 = Collections.emptyMap();

        return new Object[][]{
                {scimToLocalMappings1, expectedSyncedAttributes1, false},
                {scimToLocalMappings2, expectedSyncedAttributes2, false},
                {null, null, true}
        };
    }

    /**
     * Makes the mock report what a user store without a paginated role listing reports.
     */
    private void mockUnpaginatedRoleListing(AbstractUserStoreManager userStoreManager) throws UserStoreException {

        when(userStoreManager.listRoleNames(anyString(), anyInt(), anyInt()))
                .thenThrow(new org.wso2.carbon.user.core.NotImplementedException(
                        "Paginated role listing is not implemented."));
    }

    /**
     * Build a group object with the given params to mock the userstore response.
     *
     * @param groupName  Name of the group.
     * @param groupId    Group id.
     * @param domainName Domain name.
     * @return Group object.
     */
    private org.wso2.carbon.user.core.common.Group buildUserCoreGroupResponse(String groupName, String groupId,
                                                                              String domainName) {

        org.wso2.carbon.user.core.common.Group group = new org.wso2.carbon.user.core.common.Group();
        group.setGroupName(groupName);
        group.setGroupID(groupId);
        group.setUserStoreDomain(domainName);
        return group;
    }

    private List<org.wso2.carbon.identity.configuration.mgt.core.model.Attribute> getResourceAttribute() {

        org.wso2.carbon.identity.configuration.mgt.core.model.Attribute attribute =
                new org.wso2.carbon.identity.configuration.mgt.core.model.Attribute();
        attribute.setKey("userResponseMaxLimit");
        attribute.setValue("100");

        List<org.wso2.carbon.identity.configuration.mgt.core.model.Attribute> attributes = new ArrayList<>();
        attributes.add(attribute);
        return attributes;
    }

    private Resource getResource() {
        Resource resource = new Resource();
        resource.setResourceName(MAX_LIMIT_RESOURCE_NAME);
        resource.setAttributes(getResourceAttribute());
        return resource;
    }

    private void initPrivilegedCarbonContext() {

        System.setProperty(
                CarbonBaseConstants.CARBON_HOME,
                Paths.get(System.getProperty("user.dir"), "src", "test", "resources").toString()
                          );
        PrivilegedCarbonContext.startTenantFlow();
    }

    @DataProvider(name = "duplicateClaimErrorDataProvider")
    public Object[][] duplicateClaimErrorDataProvider() {

        return new Object[][]{
                {true, UniqueClaimConstants.ErrorMessages.ERROR_CODE_DUPLICATE_SINGLE_CLAIM.getCode(),
                        ConflictException.class},
                {false, UniqueClaimConstants.ErrorMessages.ERROR_CODE_DUPLICATE_SINGLE_CLAIM.getCode(),
                        BadRequestException.class},
                {true, UniqueClaimConstants.ErrorMessages.ERROR_CODE_DUPLICATE_MULTIPLE_CLAIMS.getCode(),
                        ConflictException.class},
                {false, UniqueClaimConstants.ErrorMessages.ERROR_CODE_DUPLICATE_MULTIPLE_CLAIMS.getCode(),
                        BadRequestException.class}
        };
    }

    @Test(dataProvider = "duplicateClaimErrorDataProvider")
    public void testCreateUser_DuplicateClaimErrorReturnsExpectedResponse(
            boolean isConflictOnClaimUniquenessViolationEnabled,
            String duplicateClaimErrorCode, Class<? extends AbstractCharonException> expectedException)
            throws Exception {

        User user = new User();
        user.setUserName("DomainName/testUser1");

        when(IdentityUtil.getProperty(SCIMCommonConstants.ENABLE_LOGIN_IDENTIFIERS))
                .thenReturn("false");
        scimCommonUtils.when(SCIMCommonUtils::isReturnConflictOnClaimUniquenessViolationEnabled)
                .thenReturn(isConflictOnClaimUniquenessViolationEnabled);
        when(IdentityUtil.extractDomainFromName(anyString())).thenCallRealMethod();

        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(null);

        when(mockedUserStoreManager.isExistingUser(anyString())).thenReturn(false);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString()))
                .thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);

        UserStoreException duplicateClaimException = createDuplicateClaimUserStoreClientException(duplicateClaimErrorCode);
        when(mockedUserStoreManager.addUserWithID(anyString(), any(), any(), any(), any()))
                .thenThrow(duplicateClaimException);

        IdentityEventService mockService = mock(IdentityEventService.class);
        scimCommonComponentHolder.when(SCIMCommonComponentHolder::getIdentityEventService).thenReturn(mockService);

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);

        try {
            scimUserManager.createUser(user, null);
            Assert.fail("Expected " + expectedException.getSimpleName());
        } catch (AbstractCharonException e) {
            verifyDuplicateClaimErrorResponse(e, expectedException);
        }
    }

    @DataProvider(name = "agentResourceLimitErrorDataProvider")
    public Object[][] agentResourceLimitErrorDataProvider() {

        UserStoreClientException resourceLimitException = new UserStoreClientException(
                "Agent application creation failed: Maximum number of allowed applications have been reached.",
                SCIMCommonConstants.ERROR_CODE_TIER_RESOURCE_LIMIT_REACHED);
        return new Object[][]{
                // Client exception thrown directly.
                { resourceLimitException },
                // Client exception wrapped in a UserStoreException, as thrown by the user core.
                { new org.wso2.carbon.user.core.UserStoreException("Error while persisting the user.",
                        resourceLimitException) }
        };
    }

    @Test(dataProvider = "agentResourceLimitErrorDataProvider")
    public void testCreateUser_AgentResourceLimitReachedReturnsForbidden(UserStoreException thrownException)
            throws Exception {

        User user = new User();
        user.setUserName("AGENT/9a276ed3-4b5a-4a55-89f4-9d09879e5a31");

        when(IdentityUtil.getProperty(SCIMCommonConstants.ENABLE_LOGIN_IDENTIFIERS)).thenReturn("false");
        when(IdentityUtil.extractDomainFromName(anyString())).thenCallRealMethod();
        when(IdentityUtil.getAgentIdentityUserstoreName()).thenReturn("AGENT");

        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(null);

        when(mockedUserStoreManager.isExistingUser(anyString())).thenReturn(false);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString())).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);
        when(mockedUserStoreManager.addUserWithID(anyString(), any(), any(), any(), any()))
                .thenThrow(thrownException);

        IdentityEventService mockService = mock(IdentityEventService.class);
        scimCommonComponentHolder.when(SCIMCommonComponentHolder::getIdentityEventService).thenReturn(mockService);

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);

        try {
            scimUserManager.createUser(user, null);
            Assert.fail("Expected ForbiddenException");
        } catch (ForbiddenException e) {
            // The agent application limit must surface as a 403 with a machine-readable scimType,
            // mirroring the userLimitReached handling for regular users.
            assertEquals(e.getScimType(), "applicationLimitReached");
        }
    }

    @Test
    public void testCreateUser_NonAgentResourceLimitErrorKeepsExistingBehavior() throws Exception {

        User user = new User();
        user.setUserName("DomainName/testUser1");

        when(IdentityUtil.getProperty(SCIMCommonConstants.ENABLE_LOGIN_IDENTIFIERS)).thenReturn("false");
        when(IdentityUtil.extractDomainFromName(anyString())).thenCallRealMethod();
        when(IdentityUtil.getAgentIdentityUserstoreName()).thenReturn("AGENT");

        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(null);

        when(mockedUserStoreManager.isExistingUser(anyString())).thenReturn(false);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString())).thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);
        when(mockedUserStoreManager.addUserWithID(anyString(), any(), any(), any(), any()))
                .thenThrow(new UserStoreClientException("Resource limit reached.",
                        SCIMCommonConstants.ERROR_CODE_TIER_RESOURCE_LIMIT_REACHED));

        IdentityEventService mockService = mock(IdentityEventService.class);
        scimCommonComponentHolder.when(SCIMCommonComponentHolder::getIdentityEventService).thenReturn(mockService);

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);

        try {
            scimUserManager.createUser(user, null);
            Assert.fail("Expected BadRequestException");
        } catch (BadRequestException e) {
            // Users outside the agent userstore must keep the existing error response even when the
            // exception carries the tier resource limit error code.
            assertEquals(e.getScimType(), ResponseCodeConstants.INVALID_VALUE);
        }
    }

    @Test(dataProvider = "duplicateClaimErrorDataProvider")
    public void testUpdateUser_DuplicateClaimErrorReturnsExpectedResponse(
            boolean isConflictOnClaimUniquenessViolationEnabled,
            String duplicateClaimErrorCode, Class<? extends AbstractCharonException> expectedException)
            throws Exception {

        User user = new User();
        user.setId("12345");
        user.setUserName("DomainName/testUser1");

        Map<String, String> scimToLocalClaimsMap = new HashMap<>();
        scimToLocalClaimsMap.put(SCIMConstants.CommonSchemaConstants.ID_URI, USERID_LOCAL_CLAIM);

        scimCommonUtils.when(SCIMCommonUtils::isReturnConflictOnClaimUniquenessViolationEnabled)
                .thenReturn(isConflictOnClaimUniquenessViolationEnabled);
        when(IdentityUtil.extractDomainFromName(anyString())).thenCallRealMethod();
        when(IdentityUtil.isUserStoreInUsernameCaseSensitive(anyString())).thenReturn(true);

        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(null);

        when(SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimsMap);
        resourceManagerUtil.when(() -> ResourceManagerUtil.getAllAttributeURIs(any())).thenReturn(new HashMap<>());

        SCIMUserManager scimUserManager = spy(new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME));
        doReturn(user).when(scimUserManager).getUser(anyString(), anyMap());
        when(mockedUserStoreManager.isExistingUserWithID(anyString())).thenReturn(true);

        UserStoreException duplicateClaimException = createDuplicateClaimUserStoreClientException(duplicateClaimErrorCode);
        doThrow(duplicateClaimException).when(mockedUserStoreManager)
                .setUserClaimValuesWithID(anyString(), anyMap(), nullable(String.class));

        try {
            scimUserManager.updateUser(user, Collections.emptyMap());
            Assert.fail("Expected " + expectedException.getSimpleName());
        } catch (AbstractCharonException e) {
            verifyDuplicateClaimErrorResponse(e, expectedException);
        }
    }

    @Test(dataProvider = "duplicateClaimErrorDataProvider")
    public void testUpdateUserWithMultiValuedAttributes_DuplicateClaimErrorReturnsExpectedResponse(
            boolean isConflictOnClaimUniquenessViolationEnabled,
            String duplicateClaimErrorCode, Class<? extends AbstractCharonException> expectedException)
            throws Exception {

        User user = new User();
        user.setId("12345");
        user.setUserName("DomainName/testUser1");

        Map<String, String> scimToLocalClaimsMap = new HashMap<>();
        scimToLocalClaimsMap.put(SCIMConstants.CommonSchemaConstants.ID_URI, USERID_LOCAL_CLAIM);

        scimCommonUtils.when(SCIMCommonUtils::isReturnConflictOnClaimUniquenessViolationEnabled)
                .thenReturn(isConflictOnClaimUniquenessViolationEnabled);
        when(IdentityUtil.extractDomainFromName(anyString())).thenCallRealMethod();
        when(IdentityUtil.isUserStoreInUsernameCaseSensitive(anyString())).thenReturn(true);

        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(null);

        when(SCIMCommonUtils.getSCIMtoLocalMappings()).thenReturn(scimToLocalClaimsMap);
        when(SCIMCommonUtils.convertSCIMtoLocalDialect(anyMap())).thenReturn(new HashMap<>());
        resourceManagerUtil.when(() -> ResourceManagerUtil.getAllAttributeURIs(any())).thenReturn(new HashMap<>());

        SCIMUserManager scimUserManager = spy(new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME));
        doReturn(user).when(scimUserManager).getUser(anyString(), anyMap());
        when(mockedUserStoreManager.isExistingUserWithID(anyString())).thenReturn(true);

        UserStoreException duplicateClaimException = createDuplicateClaimUserStoreClientException(duplicateClaimErrorCode);
        doThrow(duplicateClaimException).when(mockedUserStoreManager)
                .setUserClaimValuesWithID(anyString(), anyMap(), nullable(String.class));

        try {
            scimUserManager.updateUser(user, Collections.emptyMap(), Collections.emptyList());
            Assert.fail("Expected " + expectedException.getSimpleName());
        } catch (AbstractCharonException e) {
            verifyDuplicateClaimErrorResponse(e, expectedException);
        }
    }

    /**
     * Verifies that the duplicate claim error response matches the expected exception type and contains
     * the duplicate claim error message. For BadRequestException also validates the SCIM type.
     *
     * @param actualException The exception that was thrown
     * @param expectedException The expected exception class
     */
    private void verifyDuplicateClaimErrorResponse(AbstractCharonException actualException,
                                                   Class<? extends AbstractCharonException> expectedException) {

        assertTrue(expectedException.isInstance(actualException),
                "Expected " + expectedException.getSimpleName() + " but got " +
                        actualException.getClass().getSimpleName());
        assertTrue(actualException.getDetail().contains(DUPLICATE_CLAIM_ERROR_MESSAGE),
                "Exception should contain '" + DUPLICATE_CLAIM_ERROR_MESSAGE + "' error message");

        if (actualException instanceof BadRequestException) {
            BadRequestException badRequestException = (BadRequestException) actualException;
            assertEquals(badRequestException.getScimType(), ResponseCodeConstants.INVALID_VALUE,
                    "BadRequestException should have INVALID_VALUE scim type");
        }
    }

    /**
     * Creates a UserStoreClientException for duplicate claim error.
     *
     * @param duplicateClaimErrorCode The error code for the duplicate claim
     * @return UserStoreClientException
     */
    private UserStoreClientException createDuplicateClaimUserStoreClientException(String duplicateClaimErrorCode) {

        return new UserStoreClientException(
                DUPLICATE_CLAIM_ERROR_MESSAGE, duplicateClaimErrorCode,
                new PolicyViolationException("testCode", DUPLICATE_CLAIM_ERROR_MESSAGE));
    }

    @DataProvider(name = "duplicateUserUserStoreExceptionDataProvider")
    public Object[][] duplicateUserUserStoreExceptionDataProvider() {

        // {exceptionMessage, errorCode}
        // Case 1: UserStoreException with errorCode "30004" (kernel rethrows NameAlreadyBoundException).
        // Case 2: UserStoreException with errorCode "31309" (JDBC duplicate-key violation).
        // Case 3: UserStoreException with message containing "30004" but no errorCode set
        //         (legacy path where only the message carries the code).
        return new Object[][]{
                {"30004 - Username already exists in the system.", "30004"},
                {"31309 - Error occurred while adding the user to the user store.", "31309"},
                {"30004 - Username already exists in the system.", null}
        };
    }

    /**
     * Verifies that when the underlying user store throws a UserStoreException carrying a duplicate-user
     * error code (either via getErrorCode() or embedded in the exception message), createUser surfaces it
     * as a 409 ConflictException rather than a 500 / generic error. This is the regression test for the
     * race condition where two concurrent SCIM POST /Users requests pass the pre-existing-user check and
     * both attempt to add the same user.
     */
    @Test(dataProvider = "duplicateUserUserStoreExceptionDataProvider",
            expectedExceptions = ConflictException.class)
    public void testCreateUser_DuplicateUserUserStoreExceptionReturnsConflict(String exceptionMessage,
                                                                              String errorCode) throws Exception {

        User user = new User();
        user.setUserName("DomainName/testUser1");

        when(IdentityUtil.getProperty(SCIMCommonConstants.ENABLE_LOGIN_IDENTIFIERS))
                .thenReturn("false");
        when(IdentityUtil.extractDomainFromName(anyString())).thenCallRealMethod();

        when(ApplicationManagementService.getInstance()).thenReturn(applicationManagementService);
        when(applicationManagementService.getServiceProvider(anyString(), anyString())).thenReturn(null);

        // The pre-existing-user check passes (returns false), simulating the race condition where
        // the duplicate is not detected until the user store layer attempts to persist the user.
        when(mockedUserStoreManager.isExistingUser(anyString())).thenReturn(false);
        when(mockedUserStoreManager.getSecondaryUserStoreManager(anyString()))
                .thenReturn(mockedUserStoreManager);
        when(mockedUserStoreManager.isSCIMEnabled()).thenReturn(true);

        UserStoreException duplicateUserException = (errorCode != null)
                ? new UserStoreException(exceptionMessage, errorCode)
                : new UserStoreException(exceptionMessage);
        when(mockedUserStoreManager.addUserWithID(anyString(), any(), any(), any(), any()))
                .thenThrow(duplicateUserException);

        IdentityEventService mockService = mock(IdentityEventService.class);
        scimCommonComponentHolder.when(SCIMCommonComponentHolder::getIdentityEventService).thenReturn(mockService);

        SCIMUserManager scimUserManager = new SCIMUserManager(mockedUserStoreManager,
                mockClaimMetadataManagementService, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);

        scimUserManager.createUser(user, null);
        // The expectedExceptions attribute asserts that ConflictException is thrown.
    }
}
