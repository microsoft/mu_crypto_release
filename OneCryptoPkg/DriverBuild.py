# @file DriverBuild.py
# Script to Build OneCryptoPkg
#
# Copyright (c) Microsoft Corporation.
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
import io
import logging
import os
from pathlib import Path

from edk2toolext.environment.uefi_build import UefiBuilder
from edk2toolext.invocables.edk2_ci_setup import CiSetupSettingsManager
from edk2toolext.invocables.edk2_platform_build import BuildSettingsManager
from edk2toolext.invocables.edk2_setup import RequiredSubmodule, SetupSettingsManager
from edk2toolext.invocables.edk2_update import UpdateSettingsManager
from edk2toollib.utility_functions import RunCmd


# ####################################################################################### #
#                                Common Configuration                                     #
# ####################################################################################### #
class CommonPlatform:
    ''' Common settings for this platform.  Define static data here and use
        for the different parts of stuart
    '''
    PackagesSupported = ("OneCryptoPkg",)
    ArchSupported = ("IA32", "X64", "AARCH64")
    TargetsSupported = ("DEBUG", "RELEASE")
    Scopes = ('OneCrypto', 'edk2-build')
    # This script lives at <repo>/OneCryptoPkg/DriverBuild.py, so the
    # workspace root is two levels up from this file.
    WorkspaceRoot = str(Path(__file__).resolve().parent.parent)

    @staticmethod
    def GetAllSubmodules():
        rs = []

        # To avoid maintenance of this file for every new submodule
        # lets just parse the .gitmodules and add each if not already in list.
        result = io.StringIO()
        ret = RunCmd("git", "config --file .gitmodules --get-regexp path",
                     workingdir=CommonPlatform.WorkspaceRoot, outstream=result)
        # Cmd output is expected to look like:
        # submodule.MU_BASECORE.path MU_BASECORE
        if ret == 0:
            for line in result.getvalue().splitlines():
                _, _, path = line.partition(" ")
                if path is not None:
                    if path not in [x.path for x in rs]:
                        # add it with recursive since we don't know
                        rs.append(RequiredSubmodule(path, True))
        return rs

    @staticmethod
    def GetAllSubmodulePaths():
        return (sm.path for sm in CommonPlatform.GetAllSubmodules())

    @staticmethod


    @staticmethod
    def GetDependencies():
        ''' Return Git Repository Dependencies '''
        return [
            {
                "Path": "MU_BASECORE",
                "Url": "https://github.com/microsoft/mu_basecore.git",
                "Commit": "01490e7a29b5e29b1f13c469466b1894aa255697"  # MU_CHANGE
            },
            {
                "Path": "Features/MM_SUPV",
                "Url": "https://github.com/microsoft/mu_feature_mm_supv.git",
                "Commit": "3d31852ae656405369a6e859f3da4cc17ce8b5bd"
            },
            {
                "Path": "Common/MU",
                "Url": "https://github.com/microsoft/mu_plus.git",
                "Commit": "6e2c0b67a18e684158909a4b5fdd5f6aa8037501"
            }
        ]


# ####################################################################################### #
#                         Configuration for Update & Setup                                #
# ####################################################################################### #
class SettingsManager(UpdateSettingsManager, SetupSettingsManager, CiSetupSettingsManager):

    def GetPackagesSupported(self):
        ''' return iterable of edk2 packages supported by this build.
        These should be edk2 workspace relative paths '''
        return CommonPlatform.PackagesSupported

    def GetArchitecturesSupported(self):
        ''' return iterable of edk2 architectures supported by this build '''
        return CommonPlatform.ArchSupported

    def GetTargetsSupported(self):
        ''' return iterable of edk2 target tags supported by this build '''
        return CommonPlatform.TargetsSupported

    def GetRequiredSubmodules(self):
        ''' return iterable containing RequiredSubmodule objects.
        If no RequiredSubmodules return an empty iterable
        '''
        return CommonPlatform.GetAllSubmodules()

    def SetArchitectures(self, list_of_requested_architectures):
        ''' Confirm the requests architecture list is valid and configure SettingsManager
        to run only the requested architectures.

        Raise Exception if a list_of_requested_architectures is not supported
        '''
        unsupported = set(list_of_requested_architectures) - \
            set(self.GetArchitecturesSupported())
        if len(unsupported) > 0:
            errorString = (
                "Unsupported Architecture Requested: " + " ".join(unsupported))
            logging.critical(errorString)
            raise Exception(errorString)
        self.ActualArchitectures = list_of_requested_architectures

    def GetWorkspaceRoot(self):
        ''' get WorkspacePath '''
        return CommonPlatform.WorkspaceRoot

    def GetActiveScopes(self):
        ''' return tuple containing scopes that should be active for this process '''
        return CommonPlatform.Scopes

    def GetName(self):
        return "OneCryptoPkg"

    def GetDependencies(self):
        ''' Return Git Repository Dependencies '''
        return CommonPlatform.GetDependencies()

    def GetPackagesPath(self):
        ''' Return a list of paths that should be mapped as edk2 PackagesPath '''
        result = list(CommonPlatform.GetAllSubmodulePaths())
        for dep in CommonPlatform.GetDependencies():
            if dep["Path"] not in result:
                result.append(dep["Path"])
        return result


# ####################################################################################### #
#                         Actual Configuration for Platform Build                         #
# ####################################################################################### #
class PlatformBuilder(UefiBuilder, BuildSettingsManager):
    def __init__(self):
        UefiBuilder.__init__(self)

    def AddCommandLineOptions(self, parserObj):
        ''' Add command line options to the argparser '''
        parserObj.add_argument("-a", "--arch", dest="arch",
                               action="append",
                               choices=CommonPlatform.ArchSupported,
                               default=None,
                               help="target architecture(s) for the build, can be specified multiple times")
        parserObj.add_argument("-t", "--target", dest="target",
                               action="append",
                               choices=CommonPlatform.TargetsSupported,
                               help="the target(s) to build, can be specified multiple times")
        parserObj.add_argument("-sp", "--skip-packaging", dest="skip_packaging",
                               action="store_true", default=False,
                               help="skip OneCrypto packaging after build")
        parserObj.add_argument("--version", dest="version", default="0.0.0", type=str,
                               help="The version of OneCryptoPkg to use for the SBOM. Default is 0.0.0")
        parserObj.add_argument("--release-channel", choices=("development", "beta", "stable"),
                               default="development", help="SBOM release channel (default: development)")
        parserObj.add_argument("--release-tag", default="",
                               help="Original release tag to retain in the SBOM")
        parserObj.add_argument("--openssl-source-repository", default="",
                               help="Known OpenSSL source GitHub URL when origin does not identify the source fork")

    def RetrieveCommandLineOptions(self, args):
        self.target = list(set(args.target)) if args.target else list(CommonPlatform.TargetsSupported)
        self.arch = args.arch if args.arch else list(CommonPlatform.ArchSupported)
        self.skip_packaging = args.skip_packaging
        self.version = args.version
        self.release_channel = args.release_channel
        self.release_tag = args.release_tag
        self.openssl_source_repository = args.openssl_source_repository

    def GetWorkspaceRoot(self):
        ''' get WorkspacePath '''
        return CommonPlatform.WorkspaceRoot

    def GetPackagesPath(self):
        ''' Return a list of workspace relative paths that should be mapped as edk2 PackagesPath '''
        result = list(CommonPlatform.GetAllSubmodulePaths())
        for dep in CommonPlatform.GetDependencies():
            if dep["Path"] not in result:
                result.append(dep["Path"])
        return result

    def GetActiveScopes(self):
        ''' return tuple containing scopes that should be active for this process '''
        return CommonPlatform.Scopes

    def GetName(self):
        ''' Get the name of the repo, platform, or product being built '''
        ''' Used for naming the log file, among others '''
        return "OneCryptoPkg"

    def GetLoggingLevel(self, loggerType):
        ''' Get the logging level for a given type
        base == lowest logging level supported
        con  == Screen logging
        txt  == plain text file logging
        md   == markdown file logging
        '''
        return super().GetLoggingLevel(loggerType)

    def SetPlatformEnv(self):
        logging.debug("PlatformBuilder SetPlatformEnv")
        self.env.SetValue("PRODUCT_NAME", "OneCrypto", "Platform Hardcoded")
        self.env.SetValue("ACTIVE_PLATFORM", "OneCryptoPkg/OneCryptoPkg.dsc", "Platform Hardcoded")
        self.env.SetValue("OUTPUT_DIRECTORY", "Build/OneCryptoPkg", "Platform Hardcoded")
        self.env.SetValue("TARGET_ARCH", " ".join(self.arch), "CLI args")
        self.env.SetValue("TOOL_CHAIN_TAG", "CLANGPDB", "Platform Hardcoded")

        # Default turn on build reporting.
        self.env.SetValue("BUILDREPORTING", "TRUE", "Enabling build report")
        self.env.SetValue("BUILDREPORT_TYPES",
                          "PCD DEPEX FLASH BUILD_FLAGS LIBRARY FIXED_ADDRESS HASH",
                          "Setting build report types")

        return 0

    def PlatformPreBuild(self):
        return 0
    
    def Build(self):
        BUILD_LOOP_REASON = "Platform Hardcoded Build Loop"
        toolchain = self.env.GetValue("TOOL_CHAIN_TAG", "CLANGPDB")

        for target in self.target:
            # Update TARGET to current target for this loop iteration
            self.env.SetValue("TARGET", target, BUILD_LOOP_REASON, overridable=True)

            # Update BUILD_OUTPUT_BASE to the new location based off TARGET_TOOLCHAIN combination
            new_base = Path(self.env.GetValue("BUILD_OUTPUT_BASE")) / ".." / f"{target}_{toolchain}"
            self.env.GetEntry("BUILD_OUTPUT_BASE").AllowOverride()
            self.env.SetValue("BUILD_OUTPUT_BASE", new_base, BUILD_LOOP_REASON)
            
            # Update BUILDREPORT_FILE to the new location based off TARGET_TOOLCHAIN combination
            build_report = str(Path(self.env.GetValue("BUILD_OUTPUT_BASE")) / "BUILD_REPORT.TXT")
            self.env.GetEntry("BUILDREPORT_FILE").AllowOverride()
            self.env.SetValue("BUILDREPORT_FILE", build_report, BUILD_LOOP_REASON)
            
            # Build the current TARGET
            ret = super().Build()
            if ret != 0:
                return ret
        return 0

    def PlatformPostBuild(self):
        self.CreateSboms()

        # Skip packaging if requested
        if self.skip_packaging:
            logging.critical("=" * 80)
            logging.critical("Skipping post-build packaging (--skip-packaging)")
            return 0

        # Helper registered at OneCryptoPkg/Plugin/OneCryptoBundler
        self.Helper.create_package(
            workspace = self.ws,
            output_zip = Path(self.env.GetValue("BUILD_OUTPUT_BASE")) / ".." / "OneCrypto-Drivers.zip",
            architectures = self.arch,
            toolchain = self.env.GetValue("TOOL_CHAIN_TAG", "CLANGPDB"),
            targets = self.target
        )

        return 0

    def CreateSboms(self):
        """Generates an SBOM for each of the OneCryptoBin drivers that were built.
        
        The SBOM is generated and both inserted directly into the driver binary (in the.sbom section) and also written
        out to a separate CycloneDX JSON file in the build output directory.
        """
        toolchain = self.env.GetValue("TOOL_CHAIN_TAG", "CLANGPDB")

        for arch in self.arch:
            for target in self.target:

                # Helper registered at OneCryptoPkg/Plugin/OneCryptoBundler
                layout = self.Helper.get_package_layout(
                    self.ws,
                    arch,
                    target,
                    toolchain,
                )

                for file, after in layout.get("OneCryptoBin", []):
                    if file.endswith(".efi"):
                        logging.info(f"Creating SBOM for {file}")
                        efi_name = Path(after).name # after is what the file will be renamed to.
                        guid = "A7D8A8E6-2B1C-4D5F-9E3A-1C8F6B2D4E5A" if "Dxe" in efi_name else "76ABA88D-9D16-49A2-AA3A-DB6112FAC5CC"

                        # Helper registered at OneCryptoPkg/Plugin/SbomInserter
                        self.Helper.create_sbom(
                            Path(self.ws),
                            Path(file),
                            {
                                "ARCHITECTURE": arch,
                                "TARGET": target,
                                "GUID": guid,
                                "EFI_NAME": efi_name,
                                "VERSION": self.version,
                                "TOOL_CHAIN_TAG": toolchain,
                                "NON_ACCEL": self.env.GetBuildValue("NON_ACCEL", target),
                                "RELEASE_CHANNEL": self.release_channel,
                                "RELEASE_TAG": self.release_tag,
                                "OPENSSL_SOURCE_REPOSITORY": self.openssl_source_repository
                            }
                        )


if __name__ == "__main__":
    import argparse
    import sys

    from edk2toolext.invocables.edk2_platform_build import Edk2PlatformBuild
    from edk2toolext.invocables.edk2_setup import Edk2PlatformSetup
    from edk2toolext.invocables.edk2_update import Edk2Update

    print(r"   ___              ____                  _        ")
    print(r"  / _ \ _ __   ___ / ___|_ __ _   _ _ __ | |_ ___  ")
    print(r" | | | | '_ \ / _ \ |   | '__| | | | '_ \| __/ _ \ ")
    print(r" | |_| | | | |  __/ |___| |  | |_| | |_) | || (_) |")
    print(r"  \___/|_| |_|\___|\____|_|   \__, | .__/ \__\___/ ")
    print(r"                              |___/|_|              ")

    SCRIPT_PATH = os.path.relpath(__file__)
    parser = argparse.ArgumentParser(add_help=False)
    parse_group = parser.add_mutually_exclusive_group()
    parse_group.add_argument("--update", "--UPDATE",
                             action='store_true', help="Invokes stuart_update")
    parse_group.add_argument("--setup", "--SETUP",
                             action='store_true', help="Invokes stuart_setup")
    args, remaining = parser.parse_known_args()
    new_args = ["stuart", "-c", SCRIPT_PATH]
    new_args = new_args + remaining
    sys.argv = new_args

    if args.setup:
        print("Running stuart_setup -c " + SCRIPT_PATH)
        Edk2PlatformSetup().Invoke()
    elif args.update:
        print("Running stuart_update -c " + SCRIPT_PATH)
        Edk2Update().Invoke()
    else:
        print("Running stuart_build -c " + SCRIPT_PATH)
        Edk2PlatformBuild().Invoke()
