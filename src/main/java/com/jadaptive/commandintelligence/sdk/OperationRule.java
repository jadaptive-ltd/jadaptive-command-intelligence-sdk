package com.jadaptive.commandintelligence.sdk;

import java.util.List;

/** Exact workspace operation. Manage with a registered Bridge node's credentials. */
public record OperationRule(String id, String tenant, String workspace, String node, Spec spec,
                            String evidence, String createdAt, String createdBy, String executionId) {
    public enum Action { ALLOW, BLOCK }
    public enum Scope { GLOBAL, NODE, SSH_ACCOUNT }
    /** GLOBAL covers the authenticated workspace. NODE and SSH_ACCOUNT use the calling installation. */
    public record Spec(Action action, Scope scope, String command, String host, Integer port,
                       String identity, List<String> privilegeChain, Boolean persistentShell) {
        public Spec { privilegeChain = privilegeChain == null ? List.of() : List.copyOf(privilegeChain); }
        public static Spec account(Action action,String command,String host,int port,String identity) {
            return new Spec(action,Scope.SSH_ACCOUNT,command,host,port,identity,List.of(),null);
        }
        public static Spec node(Action action,String command) {
            return new Spec(action,Scope.NODE,command,null,null,null,List.of(),null);
        }
        public static Spec global(Action action,String command) {
            return new Spec(action,Scope.GLOBAL,command,null,null,null,List.of(),null);
        }
        @Override public String toString() { return "OperationSpec["+action+", "+scope+"]"; }
    }
}
