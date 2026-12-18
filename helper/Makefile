TARGET := iphone:clang:16.5:15.0
ARCHS = arm64
THEOS_PACKAGE_SCHEME = rootless

include $(THEOS)/makefiles/common.mk

TOOL_NAME = htpnclonehelper
htpnclonehelper_FILES = main.m
htpnclonehelper_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
htpnclonehelper_FRAMEWORKS = Foundation
htpnclonehelper_LIBRARIES = z
htpnclonehelper_CODESIGN_FLAGS = -Shelper.entitlements
htpnclonehelper_INSTALL_PATH = /Applications/HTPNClone.app

include $(THEOS_MAKE_PATH)/tool.mk
