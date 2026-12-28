/*
 * Copyright (C) 2026 Nekono Nana KAKKO KARI
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package org.sufficientlysecure.keychain.remote;


import java.util.List;

import android.content.Intent;
import androidx.annotation.Nullable;


/**
 * Common request validation for remote API services. The checker produces protocol-neutral
 * results; each service converts those into its own error/pending-intent response format.
 */
public final class ApiRequirementsChecker {
    public enum Failure {
        MISSING_PARAMETERS,
        INCOMPATIBLE_API_VERSION,
        PERMISSION_DENIED
    }

    public static final class Result {
        private static final Result OK =
                new Result(null, null, -1, null, null);

        @Nullable
        private final Failure failure;
        @Nullable
        private final String missingParametersMessage;
        private final int usedApiVersion;
        @Nullable
        private final List<Integer> supportedApiVersions;
        @Nullable
        private final ApiPermissionHelper.PermissionResult permissionResult;

        private Result(@Nullable Failure failure, @Nullable String missingParametersMessage,
                int usedApiVersion, @Nullable List<Integer> supportedApiVersions,
                @Nullable ApiPermissionHelper.PermissionResult permissionResult) {
            this.failure = failure;
            this.missingParametersMessage = missingParametersMessage;
            this.usedApiVersion = usedApiVersion;
            this.supportedApiVersions = supportedApiVersions;
            this.permissionResult = permissionResult;
        }

        static Result missingParameters(String message) {
            return new Result(Failure.MISSING_PARAMETERS, message, -1, null, null);
        }

        static Result incompatibleApiVersion(int usedApiVersion, List<Integer> supportedApiVersions) {
            return new Result(Failure.INCOMPATIBLE_API_VERSION, null, usedApiVersion,
                    supportedApiVersions, null);
        }

        static Result permissionDenied(ApiPermissionHelper.PermissionResult permissionResult) {
            return new Result(Failure.PERMISSION_DENIED, null, -1, null, permissionResult);
        }

        public boolean isOk() {
            return failure == null;
        }

        @Nullable
        public Failure getFailure() {
            return failure;
        }

        @Nullable
        public String getMissingParametersMessage() {
            return missingParametersMessage;
        }

        public int getUsedApiVersion() {
            return usedApiVersion;
        }

        @Nullable
        public List<Integer> getSupportedApiVersions() {
            return supportedApiVersions;
        }

        @Nullable
        public ApiPermissionHelper.PermissionResult getPermissionResult() {
            return permissionResult;
        }
    }

    private ApiRequirementsChecker() {
    }

    public static Result checkDataAndApiVersion(@Nullable Intent data, String apiVersionExtra,
            int invalidApiVersion, List<Integer> supportedVersions, String missingParametersMessage) {
        if (data == null) {
            return Result.missingParameters(missingParametersMessage);
        }

        int usedApiVersion = data.getIntExtra(apiVersionExtra, invalidApiVersion);
        if (!supportedVersions.contains(usedApiVersion)) {
            return Result.incompatibleApiVersion(usedApiVersion, supportedVersions);
        }
        return Result.OK;
    }

    public static Result checkPermission(ApiPermissionHelper permissionHelper, Intent data) {
        ApiPermissionHelper.PermissionResult permissionResult = permissionHelper.checkPermission(data);
        if (permissionResult.isAllowed()) {
            return Result.OK;
        }
        return Result.permissionDenied(permissionResult);
    }

    public static Result check(@Nullable Intent data, String apiVersionExtra, int invalidApiVersion,
            List<Integer> supportedVersions, String missingParametersMessage,
            ApiPermissionHelper permissionHelper, boolean verifyPermission) {
        Result result = checkDataAndApiVersion(data, apiVersionExtra, invalidApiVersion,
                supportedVersions, missingParametersMessage);
        if (!result.isOk() || !verifyPermission) {
            return result;
        }
        return checkPermission(permissionHelper, data);
    }
}
