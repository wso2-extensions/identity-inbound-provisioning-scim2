/*
 * Copyright (c) 2017, WSO2 LLC. (http://www.wso2.org)
 *
 * WSO2 Inc. licenses this file to you under the Apache License,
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

package org.wso2.carbon.identity.scim2.common.utils;

import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.CarbonConstants;
import org.wso2.carbon.base.CarbonBaseConstants;
import org.wso2.carbon.identity.claim.metadata.mgt.ClaimMetadataManagementService;
import org.wso2.carbon.identity.claim.metadata.mgt.exception.ClaimMetadataException;
import org.wso2.carbon.identity.claim.metadata.mgt.model.LocalClaim;
import org.wso2.carbon.identity.claim.metadata.mgt.util.ClaimConstants;
import org.wso2.carbon.identity.configuration.mgt.core.ConfigurationManager;
import org.wso2.carbon.identity.configuration.mgt.core.exception.ConfigurationManagementException;
import org.wso2.carbon.identity.configuration.mgt.core.model.Attribute;
import org.wso2.carbon.identity.configuration.mgt.core.model.Resource;
import org.wso2.carbon.identity.core.ServiceURL;
import org.wso2.carbon.identity.core.ServiceURLBuilder;
import org.wso2.carbon.identity.core.DefaultServiceURLBuilder;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.scim2.common.internal.component.SCIMCommonComponentHolder;
import org.wso2.carbon.identity.scim2.common.test.utils.CommonTestUtils;
import org.wso2.carbon.user.core.UserCoreConstants;
import org.wso2.carbon.user.core.util.UserCoreUtil;
import org.wso2.charon3.core.exceptions.BadRequestException;
import org.wso2.charon3.core.exceptions.CharonException;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.when;
import static org.mockito.MockitoAnnotations.initMocks;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.assertFalse;

public class SCIMCommonUtilsTest {

    private static final String ID = "8a439cf6-3c6b-47d2-94bf-34d072495af3";
    private static final String SCIM_URL = "https://localhost:9443/scim2";
    private String scimUserLocation = SCIM_URL + SCIMCommonConstants.USERS;
    private String scimGroupLocation = SCIM_URL + SCIMCommonConstants.GROUPS;
    private String scimServiceProviderConfig = SCIM_URL + SCIMCommonConstants.SERVICE_PROVIDER_CONFIG;
    private String scimResourceType = SCIM_URL + SCIMCommonConstants.RESOURCE_TYPE;
    private static final String SCIM2_ROLES_V3_LOCATION_URI_BASE = "https://localhost:9443/scim2/v3/Roles/";
    private static final String SCIM2_ROLES_V2_LOCATION_URI_BASE = "https://localhost:9443/scim2/v2/Roles/";
    private static final String SCIM2_ROLES_V1_LOCATION_URI_BASE = "https://localhost:9443/scim2/Roles/";

    @Mock
    ServiceURL serviceURL;

    @Mock
    ServiceURL serviceURL1;

    @Mock
    DefaultServiceURLBuilder defaultServiceURLBuilder;

    @Mock
    DefaultServiceURLBuilder defaultServiceURLBuilder1;

    @Mock
    ConfigurationManager configurationManager;

    private MockedStatic<UserCoreUtil> userCoreUtil;
    private MockedStatic<IdentityTenantUtil> identityTenantUtil;
    private MockedStatic<ServiceURLBuilder> serviceURLBuilder;
    private MockedStatic<IdentityUtil> identityUtil;
    private MockedStatic<SCIMCommonComponentHolder> scimComponentHolder;

    @BeforeMethod
    public void setUp() throws Exception {
        initMocks(this);
        identityUtil = mockStatic(IdentityUtil.class);
        userCoreUtil = mockStatic(UserCoreUtil.class);
        identityTenantUtil = mockStatic(IdentityTenantUtil.class);
        serviceURLBuilder = mockStatic(ServiceURLBuilder.class);
        scimComponentHolder = mockStatic(SCIMCommonComponentHolder.class);
        identityUtil.when(() -> IdentityUtil.getServerURL(anyString(), anyBoolean(), anyBoolean())).thenReturn(SCIM_URL);
        identityUtil.when(() -> IdentityUtil.getPrimaryDomainName()).thenReturn(UserCoreConstants.PRIMARY_DEFAULT_DOMAIN_NAME);
        serviceURLBuilder.when(() -> ServiceURLBuilder.create()).thenReturn(defaultServiceURLBuilder);
        when(defaultServiceURLBuilder.build()).thenReturn(serviceURL);
        when(defaultServiceURLBuilder.addPath(SCIMCommonConstants.SCIM2_ENDPOINT)).thenReturn
                (defaultServiceURLBuilder1);
        when(defaultServiceURLBuilder1.build()).thenReturn(serviceURL1);
        when(serviceURL1.getAbsolutePublicURL()).thenReturn("https://localhost:9443/scim2");
        when(serviceURL.getAbsolutePublicURL()).thenReturn("https://localhost:9443");
        identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomainFromContext()).thenReturn("carbon.super"); 
    }

    @AfterMethod
    public void tearDown() {
        identityUtil.close();
        userCoreUtil.close();
        identityTenantUtil.close();
        serviceURLBuilder.close();
        scimComponentHolder.close();
        System.clearProperty(CarbonBaseConstants.CARBON_HOME);
    }

    @Test(dataProvider = "tenantURLQualifyData")
    public void testGetSCIMUserURL(boolean isTenantQualifyURLEnabled) throws Exception {

        identityTenantUtil.when(() -> IdentityTenantUtil.isTenantQualifiedUrlsEnabled()).thenReturn(isTenantQualifyURLEnabled);
        String scimUserURL = SCIMCommonUtils.getSCIMUserURL(ID);
        assertEquals(scimUserURL, scimUserLocation + "/" + ID);
    }

    @Test(dataProvider = "tenantURLQualifyData")
    public void testGetSCIMUserURLForNullId(boolean isTenantQualifyURLEnabled) throws Exception {

        identityTenantUtil.when(() -> IdentityTenantUtil.isTenantQualifiedUrlsEnabled()).thenReturn(isTenantQualifyURLEnabled);
        String scimUserURL = SCIMCommonUtils.getSCIMUserURL(null);
        assertEquals(scimUserURL, null);
    }

    @Test(dataProvider = "tenantURLQualifyData")
    public void testGetSCIMGroupURL(boolean isTenantQualifyURLEnabled) throws Exception {

        identityTenantUtil.when(() -> IdentityTenantUtil.isTenantQualifiedUrlsEnabled()).thenReturn(isTenantQualifyURLEnabled);
        String scimGroupURL = SCIMCommonUtils.getSCIMGroupURL(ID);
        assertEquals(scimGroupURL, scimGroupLocation + "/" + ID);
    }

    @Test(dataProvider = "tenantURLQualifyData")
    public void testGetSCIMGroupURLForNullId(boolean isTenantQualifyURLEnabled) throws Exception {

        identityTenantUtil.when(() -> IdentityTenantUtil.isTenantQualifiedUrlsEnabled()).thenReturn(isTenantQualifyURLEnabled);
        String scimGroupURL = SCIMCommonUtils.getSCIMGroupURL(null);
        assertEquals(scimGroupURL, null);
    }

    @Test(dataProvider = "tenantURLQualifyData")
    public void testGetSCIMServiceProviderConfigURL(boolean isTenantQualifyURLEnabled) throws Exception {

        identityTenantUtil.when(() -> IdentityTenantUtil.isTenantQualifiedUrlsEnabled()).thenReturn(isTenantQualifyURLEnabled);
        String scimServiceProviderConfigURL = SCIMCommonUtils.getSCIMServiceProviderConfigURL(ID);
        assertEquals(scimServiceProviderConfigURL, scimServiceProviderConfig);
    }

    @Test(dataProvider = "tenantURLQualifyData")
    public void testGetSCIMUserURL1(boolean isTenantQualifyURLEnabled) throws Exception {

        identityTenantUtil.when(() -> IdentityTenantUtil.isTenantQualifiedUrlsEnabled()).thenReturn(isTenantQualifyURLEnabled);
        String scimUsersURL = SCIMCommonUtils.getSCIMUserURL();
        assertEquals(scimUsersURL, scimUserLocation);
    }

    @Test(dataProvider = "tenantURLQualifyData")
    public void testGetSCIMGroupURL1(boolean isTenantQualifyURLEnabled) throws Exception {

        identityTenantUtil.when(() -> IdentityTenantUtil.isTenantQualifiedUrlsEnabled()).thenReturn(isTenantQualifyURLEnabled);
        String scimGroupsURL = SCIMCommonUtils.getSCIMGroupURL();
        assertEquals(scimGroupsURL, scimGroupLocation);
    }

    @Test(dataProvider = "tenantURLQualifyData")
    public void testGetSCIMServiceProviderConfigURL1(boolean isTenantQualifyURLEnabled) throws Exception {

        identityTenantUtil.when(() -> IdentityTenantUtil.isTenantQualifiedUrlsEnabled()).thenReturn(isTenantQualifyURLEnabled);
        String scimServiceProviderConfigURL = SCIMCommonUtils.getSCIMServiceProviderConfigURL();
        assertEquals(scimServiceProviderConfigURL, scimServiceProviderConfig);
    }

    @Test(dataProvider = "tenantURLQualifyData")
    public void testGetSCIMResourceTypeURL(boolean isTenantQualifyURLEnabled) throws Exception {

        identityTenantUtil.when(() -> IdentityTenantUtil.isTenantQualifiedUrlsEnabled()).thenReturn(isTenantQualifyURLEnabled);
        String scimResourceTypeURL = SCIMCommonUtils.getSCIMResourceTypeURL();
        assertEquals(scimResourceTypeURL, scimResourceType);
    }

    @DataProvider(name = "groupNames")
    public Object[][] getGroupNames() {
        return new Object[][]{
                {null, null},
                {"TESTDOMAIN/testGroup", "TESTDOMAIN/testGroup"},
                {"testGroup", UserCoreConstants.PRIMARY_DEFAULT_DOMAIN_NAME + CarbonConstants.DOMAIN_SEPARATOR + "testGroup"}
        };
    }

    @Test(dataProvider = "groupNames")
    public void testGetGroupNameWithDomain(String paramValue, String expectedResult) throws Exception {
        assertEquals(SCIMCommonUtils.getGroupNameWithDomain(paramValue), expectedResult);
    }

    @DataProvider(name = "groupNamesWithDomain")
    public Object[][] getGroupNamesWithDomain() {
        return new Object[][]{
                {null, null},
                {"TESTDOMAIN/testGroup", "TESTDOMAIN/testGroup"},
                {UserCoreConstants.PRIMARY_DEFAULT_DOMAIN_NAME + "/testGroup", "testGroup"},
                {"testGroup", "testGroup"}
        };
    }

    @Test(dataProvider = "groupNamesWithDomain")
    public void testGetPrimaryFreeGroupName(String groupName, String expectedResult) throws Exception {
        assertEquals(SCIMCommonUtils.getPrimaryFreeGroupName(groupName), expectedResult);
    }

    @DataProvider(name = "threadLocalData")
    public Object[][] threadLocalData() {
        return new Object[][]{
                {true, true},
                {false, false}
        };
    }

    @Test
    public void testUnsetThreadLocalToSkipSetUserClaimsListeners() throws Exception {
        SCIMCommonUtils.unsetThreadLocalToSkipSetUserClaimsListeners();
        assertNull(SCIMCommonUtils.getThreadLocalToSkipSetUserClaimsListeners());
    }

    @Test(dataProvider = "threadLocalData")
    public void testGetThreadLocalToSkipSetUserClaimsListeners(Boolean value, Boolean expectedResult) throws Exception {
        SCIMCommonUtils.setThreadLocalToSkipSetUserClaimsListeners(value);
        assertEquals(SCIMCommonUtils.getThreadLocalToSkipSetUserClaimsListeners(), expectedResult);
    }

    @Test(dataProvider = "threadLocalData")
    public void testSetThreadLocalToSkipSetUserClaimsListeners(Boolean value, Boolean expectedResult) throws Exception {
        SCIMCommonUtils.setThreadLocalToSkipSetUserClaimsListeners(value);
        assertEquals(SCIMCommonUtils.getThreadLocalToSkipSetUserClaimsListeners(), expectedResult);
    }

    @Test
    public void testUnsetThreadLocalIsManagedThroughSCIMEP() throws Exception {
        SCIMCommonUtils.unsetThreadLocalIsManagedThroughSCIMEP();
        assertNull(SCIMCommonUtils.getThreadLocalIsManagedThroughSCIMEP());
    }

    @Test(dataProvider = "threadLocalData")
    public void testGetThreadLocalIsManagedThroughSCIMEP(Boolean value, Boolean expectedResult) throws Exception {
        SCIMCommonUtils.setThreadLocalIsManagedThroughSCIMEP(value);
        assertEquals(SCIMCommonUtils.getThreadLocalIsManagedThroughSCIMEP(), expectedResult);
    }

    @Test(dataProvider = "threadLocalData")
    public void testSetThreadLocalIsManagedThroughSCIMEP(Boolean value, Boolean expectedResult) throws Exception {
        SCIMCommonUtils.setThreadLocalIsManagedThroughSCIMEP(value);
        assertEquals(SCIMCommonUtils.getThreadLocalIsManagedThroughSCIMEP(), expectedResult);
    }

    @Test
    public void testUnsetThreadLocalIsSCIMAgentFlow() throws Exception {
        SCIMCommonUtils.unsetThreadLocalIsSCIMAgentFlow();
        assertNull(SCIMCommonUtils.getThreadLocalIsSCIMAgentFlow());
    }

    @Test(dataProvider = "threadLocalData")
    public void testGetThreadLocalIsSCIMAgentFlow(Boolean value, Boolean expectedResult) throws Exception {
        SCIMCommonUtils.setThreadLocalIsSCIMAgentFlow(value);
        assertEquals(SCIMCommonUtils.getThreadLocalIsSCIMAgentFlow(), expectedResult);
    }

    @Test(dataProvider = "threadLocalData")
    public void testSetThreadLocalIsSCIMAgentFlow(Boolean value, Boolean expectedResult) throws Exception {
        SCIMCommonUtils.setThreadLocalIsSCIMAgentFlow(value);
        assertEquals(SCIMCommonUtils.getThreadLocalIsSCIMAgentFlow(), expectedResult);
    }

    @Test
    public void testGetGlobalConsumerId() throws Exception {
        String tenantDomain = "testTenantDomain";
        CommonTestUtils.initPrivilegedCarbonContext(tenantDomain);
        identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomainFromContext()).thenReturn(tenantDomain);
        assertEquals(SCIMCommonUtils.getGlobalConsumerId(), tenantDomain);
    }

    @Test
    public void testGetUserConsumerId() throws Exception {
        String userConsumerId = "testConsumerId";
        CommonTestUtils.initPrivilegedCarbonContext();
        userCoreUtil.when(() -> UserCoreUtil.addTenantDomainToEntry(anyString(), anyString())).thenReturn(userConsumerId);

        assertEquals(SCIMCommonUtils.getUserConsumerId(), userConsumerId);
    }

    @DataProvider(name = "tenantURLQualifyData")
    public Object[][] tenantURLQualifyData() {
        return new Object[][]{
                {true},
                {false}
        };
    }

    @DataProvider
    public Object[][] getServerWideUserEndpointMaxLimitEnabledData() {
        return new Object[][]{
                {"", true},
                {null, true},
                {"true", true},
                {"false", false},
        };
    }

    @Test(dataProvider = "getServerWideUserEndpointMaxLimitEnabledData")
    public void testIsConsiderServerWideUserEndpointMaxLimitEnabled(Object value, boolean isExpectedResultTrue) {

        identityUtil.when(() -> IdentityUtil.getProperty(SCIMCommonConstants.CONSIDER_SERVER_WIDE_MAX_LIMIT_ENABLED))
                .thenReturn(value);
        if (isExpectedResultTrue) {
            assertTrue(SCIMCommonUtils.isConsiderServerWideUserEndpointMaxLimitEnabled());
        } else {
            assertFalse(SCIMCommonUtils.isConsiderServerWideUserEndpointMaxLimitEnabled());
        }
    }

    @Test(dataProvider = "tenantURLQualifyData")
    public void testGetSCIMAgentURL(boolean isTenantQualifyURLEnabled) throws Exception {
        identityTenantUtil.when(() -> IdentityTenantUtil.isTenantQualifiedUrlsEnabled()).thenReturn(isTenantQualifyURLEnabled);
        String expectedAgentURL = SCIM_URL + SCIMCommonConstants.AGENTS_ENDPOINT;
        String scimAgentURL = SCIMCommonUtils.getSCIMAgentURL();
        assertEquals(scimAgentURL, expectedAgentURL);
    }
    
    @Test(dataProvider = "tenantURLQualifyData")
    public void testGetSCIMUserURL_AgentFlowContext(boolean isTenantQualifyURLEnabled) throws Exception {
        // Simulate agent flow context
        SCIMCommonUtils.setThreadLocalIsSCIMAgentFlow(true);
        identityTenantUtil.when(() -> IdentityTenantUtil.isTenantQualifiedUrlsEnabled()).thenReturn(isTenantQualifyURLEnabled);
        String expectedAgentUserURL = SCIM_URL + SCIMCommonConstants.AGENTS_ENDPOINT + "/" + ID;
        String scimUserURL = SCIMCommonUtils.getSCIMUserURL(ID);
        assertEquals(scimUserURL, expectedAgentUserURL);
        SCIMCommonUtils.unsetThreadLocalIsSCIMAgentFlow();
    }

    @Test(dataProvider = "tenantURLQualifyData")
    public void testGetSCIMUserURL_AgentFlowContext_NullId(boolean isTenantQualifyURLEnabled) throws Exception {
        SCIMCommonUtils.setThreadLocalIsSCIMAgentFlow(true);
        identityTenantUtil.when(() -> IdentityTenantUtil.isTenantQualifiedUrlsEnabled()).thenReturn(isTenantQualifyURLEnabled);
        String scimUserURL = SCIMCommonUtils.getSCIMUserURL(null);
        assertNull(scimUserURL);
        SCIMCommonUtils.unsetThreadLocalIsSCIMAgentFlow();
    }

    @DataProvider
    public Object[][] conflictOnClaimUniquenessViolationData() {
        return new Object[][]{
                // Config store value, server config value, expected result.

                // Config store has values - should use config store, ignore server config.
                {"true", "false", true},          // Config store "true" takes priority.
                {"false", "true", false},         // Config store "false" takes priority.
                {"TRUE", "false", true},          // Config store uppercase "TRUE".
                {"False", "true", false},         // Config store mixed case "False".
                {" ", "true", true},              // Config store whitespace.
                {" ", "false", false},            // Config store whitespace.
                {"invalid", "true", false},       // Config store invalid value.

                // Config store not available - should fall back to server config.
                {null, "true", true},             // Fallback to server "true".
                {null, "false", false},           // Fallback to server "false".
                {null, "TRUE", true},             // Fallback to server uppercase.
                {null, "invalid", false},         // Fallback to server invalid value.
                {null, "", false},                // Fallback to server empty string.
                {null, null, false}               // No config anywhere - default false.
        };
    }

    @Test(dataProvider = "conflictOnClaimUniquenessViolationData",
            description = "Test various config store and server config combinations.")
    public void testIsReturnConflictOnClaimUniquenessViolationEnabled(String configStoreValue, String serverConfigValue,
                                                                      boolean expectedResult) throws Exception {

        scimComponentHolder.when(SCIMCommonComponentHolder::getConfigurationManager).thenReturn(configurationManager);

        if (configStoreValue != null) {
            // Config store has a value.
            when(configurationManager.getResource(
                    SCIMCommonConstants.RESOURCE_TYPE_COMPATIBILITY_SETTINGS,
                    SCIMCommonConstants.RESOURCE_NAME_SCIM2,
                    true
            )).thenReturn(
                    createMockResource(SCIMCommonConstants.ATTRIBUTE_NAME_RETURN_CONFLICT_ON_CLAIM_UNIQUENESS_VIOLATION,
                    configStoreValue));
        } else {
            // Config store doesn't have the value - trigger fallback.
            when(configurationManager.getResource(
                    SCIMCommonConstants.RESOURCE_TYPE_COMPATIBILITY_SETTINGS,
                    SCIMCommonConstants.RESOURCE_NAME_SCIM2,
                    true
            )).thenReturn(null);
        }

        // Setup server-level configuration (fallback).
        identityUtil.when(() ->
                        IdentityUtil.getProperty(
                                SCIMCommonConstants.SCIM2_RETURN_CONFLICT_ON_CLAIM_UNIQUENESS_VIOLATION))
                .thenReturn(serverConfigValue);

        boolean result = SCIMCommonUtils.isReturnConflictOnClaimUniquenessViolationEnabled();
        assertEquals(result, expectedResult);
    }

    @DataProvider
    public Object[][] serverConfigFallbackData() {
        return new Object[][]{
                {"true", true},
                {"false", false}
        };
    }

    @Test(dataProvider = "serverConfigFallbackData",
            description = "Test fallback to server config when configuration store throws exception.")
    public void testIsReturnConflictOnClaimUniquenessViolationEnabled_ConfigStoreException(String serverConfigValue,
                                                                                           boolean expectedResult)
            throws Exception {

        scimComponentHolder.when(SCIMCommonComponentHolder::getConfigurationManager).thenReturn(configurationManager);
        when(configurationManager.getResource(
                SCIMCommonConstants.RESOURCE_TYPE_COMPATIBILITY_SETTINGS,
                SCIMCommonConstants.RESOURCE_NAME_SCIM2,
                true
        )).thenThrow(new ConfigurationManagementException());

        identityUtil.when(() ->
                        IdentityUtil.getProperty(SCIMCommonConstants.SCIM2_RETURN_CONFLICT_ON_CLAIM_UNIQUENESS_VIOLATION))
                .thenReturn(serverConfigValue);

        boolean result = SCIMCommonUtils.isReturnConflictOnClaimUniquenessViolationEnabled();
        assertEquals(result, expectedResult);
    }

    @Test(dataProvider = "serverConfigFallbackData",
            description = "Test fallback to server config when configuration resource has null attributes.")
    public void testIsReturnConflictOnClaimUniquenessViolationEnabled_ConfigStoreResourceWithNullAttributes(
            String serverConfigValue, boolean expectedResult) throws Exception {

        scimComponentHolder.when(SCIMCommonComponentHolder::getConfigurationManager).thenReturn(configurationManager);
        when(configurationManager.getResource(
                SCIMCommonConstants.RESOURCE_TYPE_COMPATIBILITY_SETTINGS,
                SCIMCommonConstants.RESOURCE_NAME_SCIM2,
                true
        )).thenReturn(createMockResource(null, null));

        identityUtil.when(() ->
                        IdentityUtil.getProperty(SCIMCommonConstants.SCIM2_RETURN_CONFLICT_ON_CLAIM_UNIQUENESS_VIOLATION))
                .thenReturn(serverConfigValue);

        boolean result = SCIMCommonUtils.isReturnConflictOnClaimUniquenessViolationEnabled();
        assertEquals(result, expectedResult);
    }

    @Test(dataProvider = "serverConfigFallbackData",
            description = "Test fallback to server config when configuration resource has different attributes.")
    public void testIsReturnConflictOnClaimUniquenessViolationEnabled_ConfigStoreResourceWithDifferentAttribute(
            String serverConfigValue, boolean expectedResult) throws Exception {

        scimComponentHolder.when(SCIMCommonComponentHolder::getConfigurationManager).thenReturn(configurationManager);
        when(configurationManager.getResource(
                SCIMCommonConstants.RESOURCE_TYPE_COMPATIBILITY_SETTINGS,
                SCIMCommonConstants.RESOURCE_NAME_SCIM2,
                true
        )).thenReturn(createMockResource("someOtherAttribute", "someOtherValue"));

        identityUtil.when(() ->
                        IdentityUtil.getProperty(SCIMCommonConstants.SCIM2_RETURN_CONFLICT_ON_CLAIM_UNIQUENESS_VIOLATION))
                .thenReturn(serverConfigValue);

        boolean result = SCIMCommonUtils.isReturnConflictOnClaimUniquenessViolationEnabled();
        assertEquals(result, expectedResult);
    }


    /**
     * Helper method to create a mock Resource with specified attributes.
     *
     * @param key   Attribute key.
     * @param value Attribute value.
     * @return Mock Resource object with the specified attributes.
     */
    private Resource createMockResource(String key, String value) {
        Resource mockResource = new Resource();

        if (key == null) {
            mockResource.setAttributes(Collections.emptyList());
        } else {
            Attribute mockAttribute = new Attribute();
            mockAttribute.setKey(key);
            mockAttribute.setValue(value);
            mockResource.setAttributes(Collections.singletonList(mockAttribute));
        }

        return mockResource;
    }

    @DataProvider
    public Object[][] getDefaultSCIMRoleURLData() {

        return new Object[][]{
                {"v1", SCIM2_ROLES_V1_LOCATION_URI_BASE + ID},
                {"v2", SCIM2_ROLES_V2_LOCATION_URI_BASE + ID},
                {"v3", SCIM2_ROLES_V3_LOCATION_URI_BASE + ID},
                {"", SCIM2_ROLES_V3_LOCATION_URI_BASE + ID},
                {null, SCIM2_ROLES_V3_LOCATION_URI_BASE + ID},
        };
    }

    @Test(dataProvider = "getDefaultSCIMRoleURLData")
    public void testGetDefaultSCIMRoleURL(String defaultRoleVersionForRef, String expectedRoleURL) throws Exception {

        identityUtil.when(() -> IdentityUtil.getProperty(SCIMCommonConstants.DEFAULT_ROLE_API_VERSION_FOR_REF))
                .thenReturn(defaultRoleVersionForRef);
        String roleURL = SCIMCommonUtils.getDefaultSCIMRoleURL(ID);
        assertEquals(roleURL, expectedRoleURL);
    }

    @Test(description = "Both blocked claim lists are empty — should return an empty list.")
    public void testGetBlockedLocalClaimsForMeEndpoint_BothListsEmpty() {

        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_NOT_UPDATABLE_CLAIMS))
                .thenReturn(Collections.emptyList());
        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_EXTENDED_NOT_UPDATABLE_CLAIMS))
                .thenReturn(Collections.emptyList());

        LinkedHashSet<String> blocked = SCIMCommonUtils.getBlockedLocalClaimsForMeEndpoint();
        assertTrue(blocked.isEmpty());
    }

    @Test(description = "Only base identity claims are configured — should return those claims.")
    public void testGetBlockedLocalClaimsForMeEndpoint_OnlyBaseClaims() {

        List<String> baseClaims = Arrays.asList(
                "http://wso2.org/claims/identity/accountLocked",
                "http://wso2.org/claims/identity/accountDisabled");

        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_NOT_UPDATABLE_CLAIMS))
                .thenReturn(baseClaims);
        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_EXTENDED_NOT_UPDATABLE_CLAIMS))
                .thenReturn(Collections.emptyList());

        LinkedHashSet<String> blocked = SCIMCommonUtils.getBlockedLocalClaimsForMeEndpoint();
        assertEquals(blocked.size(), 2);
        assertTrue(blocked.containsAll(baseClaims));
    }

    @Test(description = "Only extended claims are configured — should return those claims.")
    public void testGetBlockedLocalClaimsForMeEndpoint_OnlyExtendedClaims() {

        List<String> extendedClaims = Collections.singletonList("http://wso2.org/claims/customClaim");

        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_NOT_UPDATABLE_CLAIMS))
                .thenReturn(Collections.emptyList());
        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_EXTENDED_NOT_UPDATABLE_CLAIMS))
                .thenReturn(extendedClaims);

        LinkedHashSet<String> blocked = SCIMCommonUtils.getBlockedLocalClaimsForMeEndpoint();
        assertEquals(blocked.size(), 1);
        assertTrue(blocked.containsAll(extendedClaims));
    }

    @Test(description = "Both lists are populated — should return the merged list.")
    public void testGetBlockedLocalClaimsForMeEndpoint_BothListsPopulated() {

        List<String> baseClaims = Arrays.asList(
                "http://wso2.org/claims/identity/accountLocked",
                "http://wso2.org/claims/identity/accountDisabled");
        List<String> extendedClaims = Arrays.asList(
                "http://wso2.org/claims/customClaim1",
                "http://wso2.org/claims/customClaim2");

        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_NOT_UPDATABLE_CLAIMS))
                .thenReturn(baseClaims);
        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_EXTENDED_NOT_UPDATABLE_CLAIMS))
                .thenReturn(extendedClaims);

        LinkedHashSet<String> blocked = SCIMCommonUtils.getBlockedLocalClaimsForMeEndpoint();
        assertEquals(blocked.size(), 4);
        assertTrue(blocked.containsAll(baseClaims));
        assertTrue(blocked.containsAll(extendedClaims));
    }

    @Test(description = "Input set contains blocked claims — should return only those claims, sorted, matching " +
            "case-insensitively.")
    public void testGetBlockedClaimsForMeEndpoint() {

        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_NOT_UPDATABLE_CLAIMS))
                .thenReturn(Collections.singletonList("http://wso2.org/claims/identity/accountLocked"));
        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_EXTENDED_NOT_UPDATABLE_CLAIMS))
                .thenReturn(Collections.singletonList("http://wso2.org/claims/identity/emailVerified"));

        Set<String> claims = new HashSet<>(Arrays.asList(
                "http://wso2.org/claims/identity/emailverified",
                "http://wso2.org/claims/identity/accountLocked",
                "http://wso2.org/claims/emailaddress"));
        List<String> blockedClaims = SCIMCommonUtils.getBlockedClaimsForMeEndpoint(claims);

        assertEquals(blockedClaims, Arrays.asList("http://wso2.org/claims/identity/accountLocked",
                "http://wso2.org/claims/identity/emailverified"));
    }

    @Test(description = "No blocked claims configured — validation should pass for any input set.")
    public void testValidateBlockedClaimsForMeEndpoint_NoBlockedClaims() throws BadRequestException {

        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_NOT_UPDATABLE_CLAIMS))
                .thenReturn(Collections.emptyList());
        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_EXTENDED_NOT_UPDATABLE_CLAIMS))
                .thenReturn(Collections.emptyList());

        // Should NOT throw.
        Set<String> claims = new HashSet<>(Arrays.asList(
                "http://wso2.org/claims/identity/accountLocked",
                "http://wso2.org/claims/emailaddress"));
        SCIMCommonUtils.validateBlockedClaimsForMeEndpoint(claims);
    }

    @Test(description = "Input set contains no blocked claims — validation should pass.")
    public void testValidateBlockedClaimsForMeEndpoint_NoneOfTheClaimsAreBlocked() throws BadRequestException {

        List<String> baseClaims = Arrays.asList(
                "http://wso2.org/claims/identity/accountLocked",
                "http://wso2.org/claims/identity/accountDisabled");

        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_NOT_UPDATABLE_CLAIMS))
                .thenReturn(baseClaims);
        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_EXTENDED_NOT_UPDATABLE_CLAIMS))
                .thenReturn(Collections.emptyList());

        // Claims being updated are NOT in the blocked list — should NOT throw.
        Set<String> claims = new HashSet<>(Arrays.asList(
                "http://wso2.org/claims/emailaddress",
                "http://wso2.org/claims/mobile"));
        SCIMCommonUtils.validateBlockedClaimsForMeEndpoint(claims);
    }

    @Test(description = "Input set contains a blocked claim — should throw BadRequestException.",
            expectedExceptions = BadRequestException.class)
    public void testValidateBlockedClaimsForMeEndpoint_BlockedClaimFound() throws BadRequestException {

        List<String> baseClaims = Collections.singletonList(
                "http://wso2.org/claims/identity/accountLocked");

        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_NOT_UPDATABLE_CLAIMS))
                .thenReturn(baseClaims);
        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_EXTENDED_NOT_UPDATABLE_CLAIMS))
                .thenReturn(Collections.emptyList());

        Set<String> claims = new HashSet<>(Arrays.asList(
                "http://wso2.org/claims/emailaddress",
                "http://wso2.org/claims/identity/accountLocked"));
        SCIMCommonUtils.validateBlockedClaimsForMeEndpoint(claims);
    }

    @Test(description = "Blocked claim matching should be case-insensitive — should throw BadRequestException.",
            expectedExceptions = BadRequestException.class)
    public void testValidateBlockedClaimsForMeEndpoint_CaseInsensitiveMatch() throws BadRequestException {

        List<String> baseClaims = Collections.singletonList(
                "http://wso2.org/claims/identity/accountLocked");

        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_NOT_UPDATABLE_CLAIMS))
                .thenReturn(baseClaims);
        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_EXTENDED_NOT_UPDATABLE_CLAIMS))
                .thenReturn(Collections.emptyList());

        // Using different casing for the blocked claim.
        Set<String> claims = new HashSet<>(
                Collections.singletonList("HTTP://WSO2.ORG/CLAIMS/IDENTITY/ACCOUNTLOCKED"));
        SCIMCommonUtils.validateBlockedClaimsForMeEndpoint(claims);
    }

    @Test(description = "Input set contains a blocked extended claim — should throw BadRequestException.",
            expectedExceptions = BadRequestException.class)
    public void testValidateBlockedClaimsForMeEndpoint_ExtendedBlockedClaimFound() throws BadRequestException {

        List<String> extendedClaims = Collections.singletonList("http://wso2.org/claims/customClaim");

        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_NOT_UPDATABLE_CLAIMS))
                .thenReturn(Collections.emptyList());
        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_EXTENDED_NOT_UPDATABLE_CLAIMS))
                .thenReturn(extendedClaims);

        Set<String> claims = new HashSet<>(Arrays.asList(
                "http://wso2.org/claims/emailaddress",
                "http://wso2.org/claims/customClaim"));
        SCIMCommonUtils.validateBlockedClaimsForMeEndpoint(claims);
    }

    @Test(description = "Empty input set with blocked claims configured — validation should pass.")
    public void testValidateBlockedClaimsForMeEndpoint_EmptyInputSet() throws BadRequestException {

        List<String> baseClaims = Collections.singletonList(
                "http://wso2.org/claims/identity/accountLocked");

        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_NOT_UPDATABLE_CLAIMS))
                .thenReturn(baseClaims);
        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_EXTENDED_NOT_UPDATABLE_CLAIMS))
                .thenReturn(Collections.emptyList());

        // Empty set of claims — should NOT throw.
        SCIMCommonUtils.validateBlockedClaimsForMeEndpoint(Collections.emptySet());
    }

    @Test(description = "Multiple blocked claims found in input — exception message should list all of them.")
    public void testValidateBlockedClaimsForMeEndpoint_MultipleBlockedClaimsFoundInMessage() {

        List<String> baseClaims = Arrays.asList(
                "http://wso2.org/claims/identity/accountLocked",
                "http://wso2.org/claims/identity/accountDisabled");

        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_NOT_UPDATABLE_CLAIMS))
                .thenReturn(baseClaims);
        identityUtil.when(() -> IdentityUtil.getPropertyAsList(
                SCIMCommonConstants.ME_ENDPOINT_EXTENDED_NOT_UPDATABLE_CLAIMS))
                .thenReturn(Collections.emptyList());

        Set<String> claims = new HashSet<>(Arrays.asList(
                "http://wso2.org/claims/identity/accountLocked",
                "http://wso2.org/claims/identity/accountDisabled",
                "http://wso2.org/claims/emailaddress"));

        try {
            SCIMCommonUtils.validateBlockedClaimsForMeEndpoint(claims);
            throw new AssertionError("Expected BadRequestException to be thrown.");
        } catch (BadRequestException e) {
            String detail = e.getDetail();
            assertTrue(detail != null
                            && (detail.contains("http://wso2.org/claims/identity/accountLocked")
                            && detail.contains("http://wso2.org/claims/identity/accountDisabled")),
                    "Exception detail should list the blocked claims.");
        }
    }

    @Test(description = "Input set contains no claims read-only for the attribute profile — validation should pass.")
    public void testValidateReadOnlyClaimsForAttributeProfile_NoReadOnlyClaims() throws Exception {

        mockLocalClaims(Arrays.asList(
                getLocalClaim("http://wso2.org/claims/emailaddress", END_USER_PROFILE, false),
                getLocalClaim("http://wso2.org/claims/mobile", END_USER_PROFILE, true)));

        Set<String> claims = new HashSet<>(Collections.singletonList("http://wso2.org/claims/emailaddress"));
        SCIMCommonUtils.validateReadOnlyClaimsForAttributeProfile(claims, END_USER_PROFILE, "carbon.super");
    }

    @Test(description = "Input set contains a claim read-only for the attribute profile — exception message should " +
            "list it.")
    public void testValidateReadOnlyClaimsForAttributeProfile_ReadOnlyClaimFound() throws Exception {

        mockLocalClaims(Arrays.asList(
                getLocalClaim("http://wso2.org/claims/emailaddress", END_USER_PROFILE, false),
                getLocalClaim("http://wso2.org/claims/mobile", END_USER_PROFILE, true)));

        Set<String> claims = new HashSet<>(Arrays.asList(
                "http://wso2.org/claims/emailaddress",
                "http://wso2.org/claims/mobile"));

        try {
            SCIMCommonUtils.validateReadOnlyClaimsForAttributeProfile(claims, END_USER_PROFILE, "carbon.super");
            throw new AssertionError("Expected BadRequestException to be thrown.");
        } catch (BadRequestException e) {
            String detail = e.getDetail();
            assertTrue(detail != null && detail.contains("http://wso2.org/claims/mobile")
                            && !detail.contains("http://wso2.org/claims/emailaddress"),
                    "Exception detail should list only the read-only claims.");
        }
    }

    @Test(description = "Claim is read-only only for a different attribute profile — validation should pass.")
    public void testValidateReadOnlyClaimsForAttributeProfile_ReadOnlyForOtherProfile() throws Exception {

        mockLocalClaims(Collections.singletonList(
                getLocalClaim("http://wso2.org/claims/mobile", CONSOLE_PROFILE, true)));

        Set<String> claims = new HashSet<>(Collections.singletonList("http://wso2.org/claims/mobile"));
        SCIMCommonUtils.validateReadOnlyClaimsForAttributeProfile(claims, END_USER_PROFILE, "carbon.super");
    }

    @Test(description = "Claim is globally read-only and the attribute profile has no read-only value — exception " +
            "should be thrown.", expectedExceptions = BadRequestException.class)
    public void testValidateReadOnlyClaimsForAttributeProfile_GlobalReadOnlyInherited() throws Exception {

        mockLocalClaims(Collections.singletonList(
                getLocalClaim("http://wso2.org/claims/department", Collections.singletonMap(
                        ClaimConstants.READ_ONLY_PROPERTY, "true"))));

        Set<String> claims = new HashSet<>(Collections.singletonList("http://wso2.org/claims/department"));
        SCIMCommonUtils.validateReadOnlyClaimsForAttributeProfile(claims, CONSOLE_PROFILE, "carbon.super");
    }

    @Test(description = "Claim is globally read-only but not read-only for the attribute profile — validation " +
            "should pass.")
    public void testValidateReadOnlyClaimsForAttributeProfile_ProfileValueOverridesGlobal() throws Exception {

        Map<String, String> claimProperties = new HashMap<>();
        claimProperties.put(ClaimConstants.READ_ONLY_PROPERTY, "true");
        claimProperties.put(getReadOnlyProfilePropertyKey(END_USER_PROFILE), "false");
        mockLocalClaims(Collections.singletonList(
                getLocalClaim("http://wso2.org/claims/department", claimProperties)));

        Set<String> claims = new HashSet<>(Collections.singletonList("http://wso2.org/claims/department"));
        SCIMCommonUtils.validateReadOnlyClaimsForAttributeProfile(claims, END_USER_PROFILE, "carbon.super");
    }

    @Test(description = "Claim has neither a global nor a profile read-only value — validation should pass.")
    public void testValidateReadOnlyClaimsForAttributeProfile_NoReadOnlyValues() throws Exception {

        mockLocalClaims(Collections.singletonList(
                getLocalClaim("http://wso2.org/claims/department", Collections.emptyMap())));

        Set<String> claims = new HashSet<>(Collections.singletonList("http://wso2.org/claims/department"));
        SCIMCommonUtils.validateReadOnlyClaimsForAttributeProfile(claims, CONSOLE_PROFILE, "carbon.super");
    }

    @Test(description = "Error while retrieving local claims — should throw CharonException.",
            expectedExceptions = CharonException.class)
    public void testValidateReadOnlyClaimsForAttributeProfile_ClaimMetadataError() throws Exception {

        ClaimMetadataManagementService claimMetadataManagementService = mock(ClaimMetadataManagementService.class);
        scimComponentHolder.when(SCIMCommonComponentHolder::getClaimManagementService)
                .thenReturn(claimMetadataManagementService);
        when(claimMetadataManagementService.getLocalClaims("carbon.super"))
                .thenThrow(new ClaimMetadataException("Error"));

        Set<String> claims = new HashSet<>(Collections.singletonList("http://wso2.org/claims/mobile"));
        SCIMCommonUtils.validateReadOnlyClaimsForAttributeProfile(claims, CONSOLE_PROFILE, "carbon.super");
    }

    @Test(description = "Empty input set — validation should pass without retrieving local claims.")
    public void testValidateReadOnlyClaimsForAttributeProfile_EmptyInputSet() throws Exception {

        SCIMCommonUtils.validateReadOnlyClaimsForAttributeProfile(Collections.emptySet(), CONSOLE_PROFILE,
                "carbon.super");
        scimComponentHolder.verify(SCIMCommonComponentHolder::getClaimManagementService, never());
    }

    @Test(description = "Input set contains claims read-only for the attribute profile — should return only those " +
            "claims, sorted.")
    public void testGetReadOnlyClaimsForAttributeProfile() throws Exception {

        mockLocalClaims(Arrays.asList(
                getLocalClaim("http://wso2.org/claims/mobile", CONSOLE_PROFILE, true),
                getLocalClaim("http://wso2.org/claims/emailaddress", CONSOLE_PROFILE, false),
                getLocalClaim("http://wso2.org/claims/department", Collections.singletonMap(
                        ClaimConstants.READ_ONLY_PROPERTY, "true")),
                getLocalClaim("http://wso2.org/claims/country", CONSOLE_PROFILE, true)));

        Set<String> claims = new HashSet<>(Arrays.asList(
                "http://wso2.org/claims/mobile",
                "http://wso2.org/claims/emailaddress",
                "http://wso2.org/claims/department"));
        List<String> readOnlyClaims = SCIMCommonUtils.getReadOnlyClaimsForAttributeProfile(claims, CONSOLE_PROFILE,
                "carbon.super");

        assertEquals(readOnlyClaims, Arrays.asList("http://wso2.org/claims/department",
                "http://wso2.org/claims/mobile"));
    }

    private void mockLocalClaims(List<LocalClaim> localClaims) throws ClaimMetadataException {

        ClaimMetadataManagementService claimMetadataManagementService = mock(ClaimMetadataManagementService.class);
        scimComponentHolder.when(SCIMCommonComponentHolder::getClaimManagementService)
                .thenReturn(claimMetadataManagementService);
        when(claimMetadataManagementService.getLocalClaims("carbon.super")).thenReturn(localClaims);
    }

    private LocalClaim getLocalClaim(String claimUri, String profileName, boolean isReadOnly) {

        Map<String, String> claimProperties = new HashMap<>();
        claimProperties.put(getReadOnlyProfilePropertyKey(profileName), String.valueOf(isReadOnly));
        return getLocalClaim(claimUri, claimProperties);
    }

    private LocalClaim getLocalClaim(String claimUri, Map<String, String> claimProperties) {

        return new LocalClaim(claimUri, Collections.emptyList(), new HashMap<>(claimProperties));
    }

    private String getReadOnlyProfilePropertyKey(String profileName) {

        return ClaimConstants.PROFILES_CLAIM_PROPERTY_PREFIX + profileName +
                ClaimConstants.CLAIM_PROFILE_PROPERTY_DELIMITER + ClaimConstants.READ_ONLY_PROPERTY;
    }

    private static final String CONSOLE_PROFILE = ClaimConstants.DefaultAllowedClaimProfile.CONSOLE.getProfileName();
    private static final String END_USER_PROFILE =
            ClaimConstants.DefaultAllowedClaimProfile.END_USER.getProfileName();
    private static final String SCIM_NICK_NAME_CLAIM = "urn:ietf:params:scim:schemas:core:2.0:User:nickName";
    private static final String SCIM_TITLE_CLAIM = "urn:ietf:params:scim:schemas:core:2.0:User:title";
    private static final String SCIM_EMAIL_CLAIM = "urn:ietf:params:scim:schemas:core:2.0:User:emails";
    private static final String LOCAL_NICK_NAME_CLAIM = "http://wso2.org/claims/nickname";
    private static final String LOCAL_EMAIL_CLAIM = "http://wso2.org/claims/emailaddress";

    @DataProvider(name = "duplicateClaimMappingOrderData")
    public Object[][] duplicateClaimMappingOrderData() {

        return new Object[][]{
                // Updated SCIM claim is iterated before the sibling holding the stored value.
                {new String[]{SCIM_NICK_NAME_CLAIM, SCIM_TITLE_CLAIM}},
                // Sibling holding the stored value is iterated before the updated SCIM claim.
                {new String[]{SCIM_TITLE_CLAIM, SCIM_NICK_NAME_CLAIM}}
        };
    }

    @Test(dataProvider = "duplicateClaimMappingOrderData",
            description = "Updated value should win over the stored value regardless of the claim iteration order.")
    public void testConvertSCIMtoLocalDialectPrefersUpdatedValueOnDuplicateMapping(String[] claimOrder)
            throws Exception {

        Map<String, String> claimValues = new HashMap<>();
        claimValues.put(SCIM_NICK_NAME_CLAIM, "new");
        claimValues.put(SCIM_TITLE_CLAIM, "old");
        Map<String, String> claimsMap = new LinkedHashMap<>();
        for (String claim : claimOrder) {
            claimsMap.put(claim, claimValues.get(claim));
        }
        claimsMap.put(SCIM_EMAIL_CLAIM, "user@example.com");

        Map<String, String> oldClaims = new HashMap<>();
        oldClaims.put(LOCAL_NICK_NAME_CLAIM, "old");

        try (MockedStatic<SCIMCommonUtils> scimCommonUtils = mockSCIMtoLocalMappings()) {

            Map<String, String> localClaims = SCIMCommonUtils.convertSCIMtoLocalDialect(claimsMap, oldClaims);

            assertEquals(localClaims.size(), 2);
            assertEquals(localClaims.get(LOCAL_NICK_NAME_CLAIM), "new");
            assertEquals(localClaims.get(LOCAL_EMAIL_CLAIM), "user@example.com");
        }
    }

    @Test(description = "Without stored values, the last resolved value should be kept on a duplicate mapping.")
    public void testConvertSCIMtoLocalDialectWithoutStoredValuesKeepsLastValue() throws Exception {

        Map<String, String> claimsMap = new LinkedHashMap<>();
        claimsMap.put(SCIM_NICK_NAME_CLAIM, "first");
        claimsMap.put(SCIM_TITLE_CLAIM, "second");

        try (MockedStatic<SCIMCommonUtils> scimCommonUtils = mockSCIMtoLocalMappings()) {

            assertEquals(SCIMCommonUtils.convertSCIMtoLocalDialect(claimsMap).get(LOCAL_NICK_NAME_CLAIM), "second");
            assertEquals(SCIMCommonUtils.convertSCIMtoLocalDialect(claimsMap, null).get(LOCAL_NICK_NAME_CLAIM),
                    "second");
        }
    }

    @Test(description = "When both duplicated claims carry new values, the last resolved value should be kept.")
    public void testConvertSCIMtoLocalDialectWithConflictingUpdatedValues() throws Exception {

        Map<String, String> claimsMap = new LinkedHashMap<>();
        claimsMap.put(SCIM_NICK_NAME_CLAIM, "first");
        claimsMap.put(SCIM_TITLE_CLAIM, "second");
        Map<String, String> oldClaims = new HashMap<>();
        oldClaims.put(LOCAL_NICK_NAME_CLAIM, "old");

        try (MockedStatic<SCIMCommonUtils> scimCommonUtils = mockSCIMtoLocalMappings()) {

            Map<String, String> localClaims = SCIMCommonUtils.convertSCIMtoLocalDialect(claimsMap, oldClaims);

            assertEquals(localClaims.get(LOCAL_NICK_NAME_CLAIM), "second");
        }
    }

    private MockedStatic<SCIMCommonUtils> mockSCIMtoLocalMappings() {

        MockedStatic<SCIMCommonUtils> scimCommonUtils = mockStatic(SCIMCommonUtils.class);
        scimCommonUtils.when(SCIMCommonUtils::getSCIMtoLocalMappings).thenReturn(getDuplicateClaimMappings());
        scimCommonUtils.when(() -> SCIMCommonUtils.convertSCIMtoLocalDialect(anyMap())).thenCallRealMethod();
        scimCommonUtils.when(() -> SCIMCommonUtils.convertSCIMtoLocalDialect(anyMap(), any()))
                .thenCallRealMethod();
        return scimCommonUtils;
    }

    private Map<String, String> getDuplicateClaimMappings() {

        Map<String, String> scimToLocalClaimMappings = new HashMap<>();
        scimToLocalClaimMappings.put(SCIM_NICK_NAME_CLAIM, LOCAL_NICK_NAME_CLAIM);
        scimToLocalClaimMappings.put(SCIM_TITLE_CLAIM, LOCAL_NICK_NAME_CLAIM);
        scimToLocalClaimMappings.put(SCIM_EMAIL_CLAIM, LOCAL_EMAIL_CLAIM);
        return scimToLocalClaimMappings;
    }
}
