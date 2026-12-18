TARGET := iphone:clang:16.5:15.0
ARCHS = arm64
THEOS_PACKAGE_SCHEME = rootless
INSTALL_TARGET_PROCESSES = HTPNClone

include $(THEOS)/makefiles/common.mk

APPLICATION_NAME = HTPNClone
HTPNClone_FILES = main.m AppDelegate.m RootViewController.m HCShared.m
HTPNClone_FRAMEWORKS = UIKit Foundation CoreGraphics
HTPNClone_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
HTPNClone_CODESIGN_FLAGS = -Sapp.entitlements

include $(THEOS_MAKE_PATH)/application.mk

SUBPROJECTS += helper isolate
include $(THEOS_MAKE_PATH)/aggregate.mk
