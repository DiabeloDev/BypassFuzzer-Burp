package com.bypassfuzzer.burp.core.idor.playbooks;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.bypassfuzzer.burp.core.idor.IdorRequestContext;
import com.bypassfuzzer.burp.http.LocatedParameter;
import java.util.ArrayList;
import java.util.List;

/**
 * PLAYBOOK: idor.body.json_parameter_pollution
 * Duplicate JSON identifier keys in different orders to catch first-wins and last-wins parser behavior.
 */
public class JsonParameterPollutionPlaybook implements IdorPlaybook {

    @Override
    public String id() {
        return "idor.body.json_parameter_pollution";
    }

    @Override
    public String displayName() {
        return "JSON Parameter Pollution";
    }

    @Override
    public String description() {
        return "Repeat JSON identifier keys in authorized/target and target/authorized order.";
    }

    @Override
    public List<IdorRequestVariant> buildVariants(IdorRequestContext context) {
        if (!context.hasJsonBodyIdentifier()) {
            return List.of();
        }

        HttpRequest targetRequest = context.targetRequest();
        String authorized = context.authorizedIdentifier();
        String target = context.targetIdentifier();
        if (authorized.isEmpty() || target.isEmpty()) {
            return List.of();
        }

        List<IdorRequestVariant> variants = new ArrayList<>();
        for (LocatedParameter parameter : context.bodyIdentifiers()) {
            JsonBodyPlaybookSupport.addDuplicateKeyVariant(
                variants,
                targetRequest,
                parameter,
                IdorPlaybookSupport.toJsonScalar(authorized),
                IdorPlaybookSupport.toJsonScalar(target),
                "duplicate keys authorized,target"
            );
            JsonBodyPlaybookSupport.addDuplicateKeyVariant(
                variants,
                targetRequest,
                parameter,
                IdorPlaybookSupport.toJsonScalar(target),
                IdorPlaybookSupport.toJsonScalar(authorized),
                "duplicate keys target,authorized"
            );
        }
        return variants;
    }
}
